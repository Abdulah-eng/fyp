#!/usr/bin/env python3
r"""
pm_log_parser.py - Process Monitor CSV Log Parser for COM Hijacking Research

This tool parses Process Monitor (ProcMon) CSV logs to identify applications
searching for missing COM registry entries under HKCU\Software\Classes\CLSID.

Educational Purpose: Understanding Windows COM architecture and registry-based
application loading mechanisms for legitimate security auditing and debugging.

[WARNING] Use only in authorized environments on systems you own or have
explicit permission to audit.

Author: Security Research Tool
License: MIT
"""

import argparse
import csv
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# Try to import winreg for Windows registry access
try:
    import winreg
    WINREG_AVAILABLE = True
except ImportError:
    WINREG_AVAILABLE = False


class ProcMonLogParser:
    """
    Parser for Process Monitor CSV log files.
    
    Identifies CLSIDs that applications attempt to load from HKCU but don't exist,
    which can indicate potential COM hijacking opportunities for security research.
    """
    
    # Required columns in ProcMon CSV export
    REQUIRED_COLUMNS = {'Process Name', 'Path', 'Result', 'Time of Day'}
    
    # Regex pattern for CLSID extraction (handles various formats)
    # Matches: {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} or XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX
    CLSID_PATTERN = re.compile(
        r'[{]?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})[}]?',
        re.IGNORECASE
    )
    
    # HKCU CLSID path pattern
    HKCU_CLSID_PATH = re.compile(
        r'HKCU\\Software\\Classes\\CLSID\\[({]?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}[)}]?',
        re.IGNORECASE
    )
    
    def __init__(self, verbose: bool = False, timeout: int = 30):
        """
        Initialize the parser.
        
        Args:
            verbose: Enable verbose output
            timeout: Timeout for registry operations in seconds
        """
        self.verbose = verbose
        self.timeout = timeout
        self.candidates: List[Dict] = []
        self.seen_clsid: Set[str] = set()
        self.total_rows = 0
        self.matched_rows = 0
        
    def log(self, message: str, force: bool = False) -> None:
        """Print message if verbose mode is enabled or force flag is set."""
        if self.verbose or force:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")
    
    def normalize_clsid(self, clsid: str) -> str:
        """
        Normalize CLSID to standard format with braces and uppercase.
        
        Args:
            clsid: Raw CLSID string
            
        Returns:
            Normalized CLSID in format {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}
        """
        match = self.CLSID_PATTERN.search(clsid)
        if match:
            return f"{{{match.group(1).upper()}}}"
        return clsid.upper()
    
    def extract_clsid_from_path(self, path: str) -> Optional[str]:
        """
        Extract CLSID from a registry path.
        
        Args:
            path: Registry path string
            
        Returns:
            Extracted CLSID or None if not found
        """
        match = self.CLSID_PATTERN.search(path)
        if match:
            return self.normalize_clsid(match.group(0))
        return None
    
    def check_hklm_clsid(self, clsid: str) -> Tuple[bool, Optional[str]]:
        """
        Check if CLSID exists in HKLM and retrieve its DLL path.
        
        Args:
            clsid: CLSID to check
            
        Returns:
            Tuple of (exists_in_hklm, dll_path)
        """
        if not WINREG_AVAILABLE:
            self.log(f"  [!] winreg not available - skipping HKLM check for {clsid}")
            return True, None  # Assume exists if we can't check
        
        try:
            # Construct the registry path
            key_path = f"Software\\Classes\\CLSID\\{clsid}\\InProcServer32"
            
            # Open HKLM key with timeout protection
            result = {'exists': False, 'dll_path': None}
            
            def query_registry():
                try:
                    key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        key_path,
                        0,
                        winreg.KEY_READ
                    )
                    try:
                        dll_path, _ = winreg.QueryValueEx(key, "")
                        result['exists'] = True
                        result['dll_path'] = dll_path if dll_path else None
                    except FileNotFoundError:
                        # Key exists but no default value
                        result['exists'] = True
                        result['dll_path'] = None
                    finally:
                        winreg.CloseKey(key)
                except FileNotFoundError:
                    # CLSID doesn't exist in HKLM
                    result['exists'] = False
                except PermissionError as e:
                    self.log(f"  [!] Permission denied accessing HKLM for {clsid}: {e}")
                    result['exists'] = True  # Assume exists on permission error
                except OSError as e:
                    self.log(f"  [!] OS error accessing registry for {clsid}: {e}")
                    result['exists'] = True
            
            # Simple timeout implementation using threading
            import threading
            thread = threading.Thread(target=query_registry)
            thread.daemon = True
            thread.start()
            thread.join(timeout=self.timeout)
            
            if thread.is_alive():
                self.log(f"  [!] Registry query timeout for {clsid}")
                return True, None  # Assume exists on timeout
            
            return result['exists'], result['dll_path']
            
        except Exception as e:
            self.log(f"  [!] Error checking HKLM for {clsid}: {e}")
            return True, None  # Assume exists on error to avoid false positives
    
    def expand_environment_variables(self, path: str) -> str:
        """
        Expand environment variables in a path.
        
        Args:
            path: Path potentially containing environment variables
            
        Returns:
            Expanded path
        """
        if not path:
            return path
        
        # Common Windows environment variables
        env_vars = {
            '%SystemRoot%': os.environ.get('SystemRoot', 'C:\\Windows'),
            '%windir%': os.environ.get('windir', 'C:\\Windows'),
            '%ProgramFiles%': os.environ.get('ProgramFiles', 'C:\\Program Files'),
            '%ProgramFiles(x86)%': os.environ.get('ProgramFiles(x86)', 'C:\\Program Files (x86)'),
            '%LOCALAPPDATA%': os.environ.get('LOCALAPPDATA', ''),
            '%APPDATA%': os.environ.get('APPDATA', ''),
        }
        
        expanded = path
        for var, value in env_vars.items():
            expanded = expanded.replace(var, value)
        
        return expanded
    
    def parse_csv_chunk(self, row: Dict, row_num: int) -> Optional[Dict]:
        """
        Parse a single CSV row and extract candidate information.
        
        Args:
            row: CSV row dictionary
            row_num: Row number for logging
            
        Returns:
            Candidate dictionary or None if not a match
        """
        try:
            # Get required fields with safe defaults
            process_name = row.get('Process Name', '')
            path = row.get('Path', '')
            result = row.get('Result', '')
            time_of_day = row.get('Time of Day', '')
            
            # Filter: Must be NAME NOT FOUND
            if result != 'NAME NOT FOUND':
                return None
            
            # Filter: Must contain HKCU\Software\Classes\CLSID
            if 'HKCU\\Software\\Classes\\CLSID' not in path:
                return None
            
            # Extract CLSID
            clsid = self.extract_clsid_from_path(path)
            if not clsid:
                self.log(f"  [!] Could not extract CLSID from path at row {row_num}: {path[:100]}")
                return None
            
            # Check if already processed (deduplication)
            if clsid in self.seen_clsid:
                return None
            self.seen_clsid.add(clsid)
            
            # Check if CLSID exists in HKLM
            exists_in_hklm, dll_path = self.check_hklm_clsid(clsid)
            
            # Only include if it exists in HKLM (legitimate COM server being redirected)
            if not exists_in_hklm:
                self.log(f"  [-] CLSID {clsid} not found in HKLM - skipping")
                return None
            
            # Build candidate entry
            candidate = {
                'clsid': clsid,
                'dll_path': self.expand_environment_variables(dll_path) if dll_path else None,
                'application': process_name,
                'time': time_of_day
            }
            
            self.log(f"  [+] Found candidate: {clsid} ({process_name})")
            if dll_path:
                self.log(f"      DLL Path: {dll_path}")
            
            return candidate
            
        except KeyError as e:
            self.log(f"  [!] Missing column {e} at row {row_num}")
            return None
        except Exception as e:
            self.log(f"  [!] Error parsing row {row_num}: {e}")
            return None
    
    def detect_encoding(self, filepath: str) -> str:
        """
        Detect file encoding by trying common encodings.
        
        Args:
            filepath: Path to the file
            
        Returns:
            Detected encoding
        """
        encodings = ['utf-8', 'utf-8-sig', 'cp1252', 'latin-1', 'utf-16']
        
        for encoding in encodings:
            try:
                with open(filepath, 'r', encoding=encoding) as f:
                    f.read(1024)  # Read first KB
                return encoding
            except UnicodeDecodeError:
                continue
        
        return 'utf-8'  # Default fallback
    
    def count_lines(self, filepath: str, encoding: str) -> int:
        """Count total lines in file for progress estimation."""
        try:
            with open(filepath, 'r', encoding=encoding) as f:
                return sum(1 for _ in f)
        except Exception:
            return 0
    
    def parse_file(self, input_path: str) -> List[Dict]:
        """
        Parse the ProcMon CSV log file.
        
        Args:
            input_path: Path to the CSV file
            
        Returns:
            List of candidate dictionaries
            
        Raises:
            FileNotFoundError: If input file doesn't exist
            ValueError: If CSV is malformed or missing required columns
        """
        # Verify file exists
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"Input file not found: {input_path}")
        
        # Detect encoding
        encoding = self.detect_encoding(input_path)
        self.log(f"Detected file encoding: {encoding}")
        
        # Count total lines for progress
        self.log("Counting total lines...")
        total_lines = self.count_lines(input_path, encoding)
        
        self.candidates = []
        self.seen_clsid = set()
        self.total_rows = 0
        self.matched_rows = 0
        
        start_time = time.time()
        
        try:
            with open(input_path, 'r', encoding=encoding, errors='replace') as f:
                # Read header line to detect delimiter
                header_line = f.readline()
                
                # Detect delimiter (ProcMon uses commas by default)
                delimiter = ','
                if ';' in header_line and ',' not in header_line:
                    delimiter = ';'
                elif '\t' in header_line:
                    delimiter = '\t'
                
                f.seek(0)  # Reset to beginning
                
                reader = csv.DictReader(f, delimiter=delimiter)
                
                # Validate required columns
                if reader.fieldnames is None:
                    raise ValueError("CSV file appears to be empty or malformed")
                
                # Clean field names (remove BOM, whitespace)
                cleaned_fieldnames = [name.strip() for name in reader.fieldnames]
                reader.fieldnames = cleaned_fieldnames
                
                missing_columns = self.REQUIRED_COLUMNS - set(cleaned_fieldnames)
                if missing_columns:
                    raise ValueError(
                        f"Missing required columns: {missing_columns}. "
                        f"Available columns: {cleaned_fieldnames}"
                    )
                
                self.log(f"Starting parse with {total_lines} total lines...")
                self.log(f"Using delimiter: '{delimiter}'")
                
                for row_num, row in enumerate(reader, start=2):  # Start at 2 (header is row 1)
                    self.total_rows += 1
                    
                    # Progress indicator every 1000 rows
                    if self.total_rows % 1000 == 0:
                        elapsed = time.time() - start_time
                        rate = self.total_rows / elapsed if elapsed > 0 else 0
                        remaining = (total_lines - self.total_rows) / rate if rate > 0 else 0
                        
                        print(
                            f"\rProcessed {self.total_rows:,} rows | "
                            f"Rate: {rate:,.0f} rows/sec | "
                            f"ETA: {remaining:.1f}s | "
                            f"Candidates: {len(self.candidates)}",
                            end='',
                            flush=True
                        )
                    
                    candidate = self.parse_csv_chunk(row, row_num)
                    if candidate:
                        self.candidates.append(candidate)
                        self.matched_rows += 1
                
                # Final newline after progress
                print()
                
        except csv.Error as e:
            raise ValueError(f"CSV parsing error: {e}")
        except UnicodeDecodeError as e:
            raise ValueError(f"Unicode decoding error: {e}")
        
        elapsed = time.time() - start_time
        self.log(f"\nParsing complete in {elapsed:.2f} seconds", force=True)
        self.log(f"Total rows processed: {self.total_rows:,}", force=True)
        self.log(f"Candidates found: {len(self.candidates)}", force=True)
        
        return self.candidates
    
    def save_results(self, output_path: str) -> None:
        """
        Save results to JSON file.
        
        Args:
            output_path: Path for output JSON file
        """
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(self.candidates, f, indent=4)
            self.log(f"Results saved to: {output_path}", force=True)
        except PermissionError:
            raise PermissionError(f"Permission denied writing to: {output_path}")
        except Exception as e:
            raise IOError(f"Error writing output file: {e}")


def main():
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(
        description='Parse Process Monitor CSV logs to identify COM hijacking candidates.',
        epilog='''
Examples:
  %(prog)s procmon.csv output.json
  %(prog)s procmon.csv output.json --verbose
  %(prog)s procmon.csv output.json --timeout 60
  
Note: Export ProcMon logs as CSV with all columns for best results.
        ''',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        'input_file',
        help='Path to Process Monitor CSV log file'
    )
    parser.add_argument(
        'output_file',
        help='Path for output JSON file with candidates'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose output'
    )
    parser.add_argument(
        '--timeout', '-t',
        type=int,
        default=30,
        help='Timeout for registry operations in seconds (default: 30)'
    )
    
    args = parser.parse_args()
    
    # Print banner
    print("=" * 70)
    print("ProcMon Log Parser - COM Hijacking Research Tool")
    print("=" * 70)
    print()
    
    # Create parser instance
    pm_parser = ProcMonLogParser(verbose=args.verbose, timeout=args.timeout)
    
    try:
        # Parse the log file
        print(f"Input file: {args.input_file}")
        print(f"Output file: {args.output_file}")
        print()
        
        candidates = pm_parser.parse_file(args.input_file)
        
        if not candidates:
            print("\n[!] No COM hijacking candidates found in the log file.")
            print("    This could mean:")
            print("    - No applications searched for missing HKCU CLSID entries")
            print("    - The CSV format doesn't match expected ProcMon export format")
            print("    - All found CLSIDs don't exist in HKLM")
        else:
            print(f"\n[+] Found {len(candidates)} potential COM hijacking candidates!")
            
            # Save results
            pm_parser.save_results(args.output_file)
            
            # Print summary
            print("\n" + "=" * 70)
            print("SUMMARY")
            print("=" * 70)
            for i, candidate in enumerate(candidates[:10], 1):  # Show first 10
                print(f"{i}. CLSID: {candidate['clsid']}")
                print(f"   Application: {candidate['application']}")
                print(f"   DLL Path: {candidate['dll_path'] or 'Unknown'}")
                print(f"   Time: {candidate['time']}")
                print()
            
            if len(candidates) > 10:
                print(f"... and {len(candidates) - 10} more candidates (see JSON output)")
        
        return 0
        
    except FileNotFoundError as e:
        print(f"\n[ERROR] {e}")
        print("Please check that the input file exists and the path is correct.")
        return 1
    except PermissionError as e:
        print(f"\n[ERROR] {e}")
        print("Please check file permissions.")
        return 1
    except ValueError as e:
        print(f"\n[ERROR] {e}")
        print("Please ensure the CSV file is a valid ProcMon export with all columns.")
        return 1
    except Exception as e:
        print(f"\n[ERROR] Unexpected error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
