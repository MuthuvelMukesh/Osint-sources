#!/usr/bin/env python3
"""
Metadata Extractor Tool
Extract metadata from images, PDFs, and other documents.
"""

import argparse
import json
import os
from typing import Dict
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from PyPDF2 import PdfReader
from colorama import Fore, Style, init

init(autoreset=True)


class MetadataExtractor:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.file_type = os.path.splitext(file_path)[1].lower()
        self.results = {
            "file_path": file_path,
            "file_type": self.file_type,
            "metadata": {}
        }

    def extract_image_metadata(self) -> Dict:
        """Extract EXIF data from images"""
        try:
            image = Image.open(self.file_path)
            exif_data = image._getexif()
            
            if not exif_data:
                print(f"{Fore.YELLOW}No EXIF data found in image")
                return {}
            
            metadata = {}
            for tag_id, value in exif_data.items():
                tag = TAGS.get(tag_id, tag_id)
                
                # Handle GPS data specially
                if tag == "GPSInfo":
                    gps_data = {}
                    for gps_tag_id in value:
                        gps_tag = GPSTAGS.get(gps_tag_id, gps_tag_id)
                        gps_data[gps_tag] = value[gps_tag_id]
                    metadata["GPSInfo"] = gps_data
                else:
                    # Convert bytes to string for display
                    if isinstance(value, bytes):
                        try:
                            value = value.decode()
                        except:
                            value = str(value)
                    metadata[tag] = str(value)
            
            self.results["metadata"] = metadata
            return metadata
            
        except Exception as e:
            print(f"{Fore.RED}Error extracting image metadata: {e}")
            return {}

    def extract_pdf_metadata(self) -> Dict:
        """Extract metadata from PDF files"""
        try:
            reader = PdfReader(self.file_path)
            metadata = reader.metadata
            
            if not metadata:
                print(f"{Fore.YELLOW}No metadata found in PDF")
                return {}
            
            pdf_meta = {}
            for key, value in metadata.items():
                # Remove leading slash from keys
                clean_key = key.lstrip('/')
                pdf_meta[clean_key] = str(value) if value else "N/A"
            
            # Add page count
            pdf_meta["PageCount"] = len(reader.pages)
            
            self.results["metadata"] = pdf_meta
            return pdf_meta
            
        except Exception as e:
            print(f"{Fore.RED}Error extracting PDF metadata: {e}")
            return {}

    def get_file_stats(self) -> Dict:
        """Get basic file statistics"""
        try:
            stats = os.stat(self.file_path)
            return {
                "size_bytes": stats.st_size,
                "created": stats.st_ctime,
                "modified": stats.st_mtime,
                "accessed": stats.st_atime
            }
        except Exception as e:
            print(f"{Fore.RED}Error getting file stats: {e}")
            return {}

    def extract(self):
        """Extract metadata based on file type"""
        print(f"{Fore.CYAN}[*] Extracting metadata from: {self.file_path}")
        print(f"{Fore.CYAN}[*] File type: {self.file_type}")
        print(f"{Fore.CYAN}{'='*60}")
        
        # Get basic file stats
        print(f"{Fore.YELLOW}[*] Getting file statistics...")
        stats = self.get_file_stats()
        if stats:
            print(f"    {Fore.GREEN}✓ Size: {stats['size_bytes']} bytes")
        
        # Extract metadata based on file type
        image_extensions = ['.jpg', '.jpeg', '.png', '.tiff', '.bmp', '.gif']
        pdf_extensions = ['.pdf']
        
        if self.file_type in image_extensions:
            print(f"\n{Fore.YELLOW}[*] Extracting image EXIF data...")
            metadata = self.extract_image_metadata()
        elif self.file_type in pdf_extensions:
            print(f"\n{Fore.YELLOW}[*] Extracting PDF metadata...")
            metadata = self.extract_pdf_metadata()
        else:
            print(f"{Fore.RED}[!] Unsupported file type: {self.file_type}")
            print(f"    Supported: {', '.join(image_extensions + pdf_extensions)}")
            return self.results
        
        if metadata:
            print(f"    {Fore.GREEN}✓ Metadata extracted:")
            for key, value in list(metadata.items())[:15]:  # Show first 15 items
                print(f"      {key}: {value}")
            if len(metadata) > 15:
                print(f"      ... and {len(metadata) - 15} more fields")
        else:
            print(f"    {Fore.YELLOW}No metadata found")
        
        # Add file stats to results
        self.results["file_stats"] = stats
        
        print(f"{Fore.CYAN}{'='*60}")
        return self.results


def main():
    parser = argparse.ArgumentParser(description='Metadata Extractor Tool')
    parser.add_argument('--file', '-f', required=True, help='File to extract metadata from')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    args = parser.parse_args()
    
    if not os.path.exists(args.file):
        print(f"{Fore.RED}[!] Error: File not found: {args.file}")
        return
    
    extractor = MetadataExtractor(args.file)
    results = extractor.extract()
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}")


if __name__ == '__main__':
    main()
