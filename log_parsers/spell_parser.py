#!/usr/bin/env python3
"""
Spell Log Parser Implementation
Author: Assistant
Description: Implements the Spell algorithm for log template extraction
"""

import re
import pandas as pd
from collections import defaultdict, Counter
from typing import List, Dict, Tuple, Optional, Set
import os
import csv
import difflib

class SpellCluster:
    def __init__(self, template: List[str], log_ids: List[str] = None):
        self.template = template if template else []
        self.log_ids = log_ids if log_ids else []
        self.size = len(self.log_ids)
    
    def add_log(self, log_id: str):
        self.log_ids.append(log_id)
        self.size += 1
    
    def get_template_str(self) -> str:
        return " ".join(self.template)

class Spell:
    def __init__(self, tau=0.7, max_dist=2):
        """
        Initialize Spell parser
        
        Args:
            tau: similarity threshold (0-1)
            max_dist: maximum edit distance for LCS
        """
        self.tau = tau
        self.max_dist = max_dist
        self.clusters = []
        self.log_cluster_map = {}
        
    def LCS(self, seq1: List[str], seq2: List[str]) -> List[str]:
        """Longest Common Subsequence"""
        lengths = [[0] * (len(seq2) + 1) for _ in range(len(seq1) + 1)]
        
        # Build the lengths table
        for i in range(1, len(seq1) + 1):
            for j in range(1, len(seq2) + 1):
                if seq1[i-1] == seq2[j-1]:
                    lengths[i][j] = lengths[i-1][j-1] + 1
                else:
                    lengths[i][j] = max(lengths[i-1][j], lengths[i][j-1])
        
        # Reconstruct the LCS
        result = []
        i, j = len(seq1), len(seq2)
        while i > 0 and j > 0:
            if seq1[i-1] == seq2[j-1]:
                result.append(seq1[i-1])
                i -= 1
                j -= 1
            elif lengths[i-1][j] > lengths[i][j-1]:
                i -= 1
            else:
                j -= 1
        
        return result[::-1]
    
    def calculate_similarity(self, seq1: List[str], seq2: List[str]) -> float:
        """Calculate LCS-based similarity between two sequences"""
        if not seq1 or not seq2:
            return 0.0
        
        lcs = self.LCS(seq1, seq2)
        return 2.0 * len(lcs) / (len(seq1) + len(seq2))
    
    def create_template(self, seq1: List[str], seq2: List[str]) -> List[str]:
        """Create template by finding LCS and replacing non-matching parts with wildcards"""
        if not seq1 or not seq2:
            return ["<*>"] if seq1 or seq2 else []
        
        lcs = self.LCS(seq1, seq2)
        template = []
        
        i, j, k = 0, 0, 0  # pointers for seq1, seq2, lcs
        
        while i < len(seq1) or j < len(seq2):
            # Check if we're at an LCS position
            if (k < len(lcs) and 
                i < len(seq1) and j < len(seq2) and
                seq1[i] == seq2[j] == lcs[k]):
                template.append(seq1[i])
                i += 1
                j += 1
                k += 1
            else:
                # Add wildcard for non-matching parts
                template.append("<*>")
                # Advance pointers
                if i < len(seq1):
                    i += 1
                if j < len(seq2):
                    j += 1
        
        # Clean up consecutive wildcards
        cleaned_template = []
        for token in template:
            if token == "<*>" and cleaned_template and cleaned_template[-1] == "<*>":
                continue
            cleaned_template.append(token)
        
        return cleaned_template
    
    def find_best_cluster(self, tokens: List[str]) -> Tuple[Optional[SpellCluster], float]:
        """Find the best matching cluster for given tokens"""
        best_cluster = None
        best_similarity = 0.0
        
        for cluster in self.clusters:
            similarity = self.calculate_similarity(tokens, cluster.template)
            if similarity > best_similarity:
                best_similarity = similarity
                best_cluster = cluster
        
        return best_cluster, best_similarity
    
    def add_log_message(self, content: str, log_id: str):
        """Add a log message to the parser"""
        tokens = content.strip().split()
        
        if not tokens:
            return
        
        # Find best matching cluster
        best_cluster, similarity = self.find_best_cluster(tokens)
        
        if best_cluster is not None and similarity >= self.tau:
            # Update existing cluster
            new_template = self.create_template(tokens, best_cluster.template)
            best_cluster.template = new_template
            best_cluster.add_log(log_id)
            self.log_cluster_map[log_id] = best_cluster
        else:
            # Create new cluster
            new_cluster = SpellCluster(tokens, [log_id])
            self.clusters.append(new_cluster)
            self.log_cluster_map[log_id] = new_cluster
    
    def parse(self, log_file: str, log_format: str = None) -> Dict:
        """Parse log file and return results"""
        print(f"🔍 Parsing {log_file} with Spell...")
        
        results = {
            'templates': {},
            'structured_logs': [],
            'parsing_stats': {}
        }
        
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            log_id = 0
            for line in f:
                line = line.strip()
                if not line:
                    continue
                
                # Simple content extraction
                content = line
                if log_format:
                    content = self._extract_content(line, log_format)
                
                self.add_log_message(content, str(log_id))
                log_id += 1
                
                if log_id % 1000 == 0:
                    print(f"  Processed {log_id} logs...")
        
        # Generate results
        for i, cluster in enumerate(self.clusters):
            template_id = f"S{i+1}"
            results['templates'][template_id] = cluster.get_template_str()
            
            for log_id in cluster.log_ids:
                results['structured_logs'].append({
                    'LogId': log_id,
                    'EventTemplate': cluster.get_template_str(),
                    'EventId': template_id
                })
        
        results['parsing_stats'] = {
            'total_logs': log_id,
            'templates_found': len(self.clusters),
            'avg_cluster_size': sum(c.size for c in self.clusters) / len(self.clusters) if self.clusters else 0
        }
        
        print(f"✓ Found {len(self.clusters)} templates from {log_id} log messages")
        return results
    
    def _extract_content(self, line: str, log_format: str) -> str:
        """Extract log content based on format"""
        if 'sshd' in line:
            parts = line.split(': ', 1)
            return parts[1] if len(parts) > 1 else line
        return line

def parse_linux_logs(log_file: str, output_dir: str):
    """Parse Linux system logs using Spell"""
    spell = Spell(tau=0.7, max_dist=2)
    results = spell.parse(log_file)
    
    os.makedirs(output_dir, exist_ok=True)
    
    # Save templates
    templates_file = os.path.join(output_dir, 'spell_templates.csv')
    with open(templates_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['EventId', 'EventTemplate'])
        for event_id, template in results['templates'].items():
            writer.writerow([event_id, template])
    
    # Save structured logs
    structured_file = os.path.join(output_dir, 'spell_structured.csv')
    with open(structured_file, 'w', newline='', encoding='utf-8') as f:
        if results['structured_logs']:
            fieldnames = results['structured_logs'][0].keys()
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results['structured_logs'])
    
    print(f"✓ Spell results saved to {output_dir}")
    print(f"📊 Stats: {results['parsing_stats']}")
    
    return results

def parse_ebpf_logs(csv_file: str, output_dir: str):
    """Parse eBPF CSV logs using Spell"""
    print(f"🔍 Parsing eBPF logs with Spell: {csv_file}")
    
    df = pd.read_csv(csv_file)
    spell = Spell(tau=0.6, max_dist=3)  # Adjusted for structured data
    
    for idx, row in df.iterrows():
        if idx % 5000 == 0:
            print(f"  Processed {idx} events...")
        
        # Create content from key fields
        content_parts = []
        if 'eventName' in row and pd.notna(row['eventName']):
            content_parts.append(f"syscall_{row['eventName']}")
        if 'processName' in row and pd.notna(row['processName']):
            content_parts.append(f"proc_{row['processName']}")
        if 'returnValue' in row and pd.notna(row['returnValue']):
            if row['returnValue'] == 0:
                content_parts.append("success")
            else:
                content_parts.append("error")
        if 'class' in row and pd.notna(row['class']):
            content_parts.append(f"class_{row['class']}")
        
        content = " ".join(content_parts) if content_parts else f"unknown_event_{idx}"
        spell.add_log_message(content, str(idx))
    
    # Generate results
    results = {
        'templates': {},
        'structured_logs': [],
        'parsing_stats': {}
    }
    
    for i, cluster in enumerate(spell.clusters):
        template_id = f"E{i+1}"
        results['templates'][template_id] = cluster.get_template_str()
        
        for log_id in cluster.log_ids:
            results['structured_logs'].append({
                'LogId': log_id,
                'EventTemplate': cluster.get_template_str(),
                'EventId': template_id
            })
    
    results['parsing_stats'] = {
        'total_logs': len(df),
        'templates_found': len(spell.clusters),
        'avg_cluster_size': sum(c.size for c in spell.clusters) / len(spell.clusters) if spell.clusters else 0
    }
    
    # Save results
    os.makedirs(output_dir, exist_ok=True)
    
    templates_file = os.path.join(output_dir, 'ebpf_spell_templates.csv')
    with open(templates_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['EventId', 'EventTemplate'])
        for event_id, template in results['templates'].items():
            writer.writerow([event_id, template])
    
    structured_file = os.path.join(output_dir, 'ebpf_spell_structured.csv')
    with open(structured_file, 'w', newline='', encoding='utf-8') as f:
        if results['structured_logs']:
            fieldnames = results['structured_logs'][0].keys()
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results['structured_logs'])
    
    print(f"✓ eBPF Spell results saved to {output_dir}")
    print(f"📊 Stats: {results['parsing_stats']}")
    
    return results

def parse_windows_logs_advanced(csv_file: str, output_dir: str):
    """Parse Windows Sysmon logs using Spell with domain-specific logic"""
    print(f"🔍 Parsing Windows Sysmon logs with Spell: {csv_file}")
    
    df = pd.read_csv(csv_file)
    spell = Spell(tau=0.6, max_dist=2)
    
    for idx, row in df.iterrows():
        if idx % 1000 == 0:
            print(f"  Processed {idx} events...")
        
        # Create meaningful content for Windows events
        content_parts = []
        
        if 'EventID' in row and pd.notna(row['EventID']):
            content_parts.append(f"EventID_{row['EventID']}")
        
        if 'Computer' in row and pd.notna(row['Computer']):
            # Generalize computer names
            computer = str(row['Computer']).lower()
            if 'win-dc' in computer:
                content_parts.append("computer_domain_controller")
            elif 'win-host' in computer:
                content_parts.append("computer_host")
            else:
                content_parts.append("computer_unknown")
        
        if 'Image' in row and pd.notna(row['Image']):
            # Extract process name from full path
            image = str(row['Image'])
            if '\\' in image:
                process_name = image.split('\\')[-1].lower()
                content_parts.append(f"process_{process_name}")
        
        if 'User' in row and pd.notna(row['User']):
            user = str(row['User']).lower()
            if 'system' in user:
                content_parts.append("user_system")
            elif 'administrator' in user:
                content_parts.append("user_admin")
            else:
                content_parts.append("user_regular")
        
        content = " ".join(content_parts) if content_parts else f"windows_event_{idx}"
        spell.add_log_message(content, str(idx))
    
    # Generate and save results
    results = {
        'templates': {},
        'structured_logs': [],
        'parsing_stats': {}
    }
    
    for i, cluster in enumerate(spell.clusters):
        template_id = f"W{i+1}"
        results['templates'][template_id] = cluster.get_template_str()
        
        for log_id in cluster.log_ids:
            results['structured_logs'].append({
                'LogId': log_id,
                'EventTemplate': cluster.get_template_str(),
                'EventId': template_id
            })
    
    results['parsing_stats'] = {
        'total_logs': len(df),
        'templates_found': len(spell.clusters),
        'avg_cluster_size': sum(c.size for c in spell.clusters) / len(spell.clusters) if spell.clusters else 0
    }
    
    os.makedirs(output_dir, exist_ok=True)
    
    templates_file = os.path.join(output_dir, 'windows_spell_templates.csv')
    with open(templates_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['EventId', 'EventTemplate'])
        for event_id, template in results['templates'].items():
            writer.writerow([event_id, template])
    
    structured_file = os.path.join(output_dir, 'windows_spell_structured.csv')
    with open(structured_file, 'w', newline='', encoding='utf-8') as f:
        if results['structured_logs']:
            fieldnames = results['structured_logs'][0].keys()
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results['structured_logs'])
    
    print(f"✓ Windows Spell results saved to {output_dir}")
    print(f"📊 Stats: {results['parsing_stats']}")
    
    return results

if __name__ == "__main__":
    # Test Spell Parser
    print("🚀 Testing Spell Parser")
    
    # Test Linux logs
    linux_log = "/home/hammad/loghub/Linux/Linux_2k.log"
    if os.path.exists(linux_log):
        parse_linux_logs(linux_log, "/home/hammad/loghub/results/spell_linux")
    
    # Test Windows logs
    windows_csv = "/home/hammad/loghub/Windows/Sysmon/Sysmon_structured.csv"
    if os.path.exists(windows_csv):
        parse_windows_logs_advanced(windows_csv, "/home/hammad/loghub/results/spell_windows")
    
    # Test eBPF logs (sample)
    ebpf_csv = "/home/hammad/loghub/Linux/eBPF/eBPF_csv.csv"
    if os.path.exists(ebpf_csv):
        print(f"\n⚠️  Processing eBPF sample for demo...")
        df_sample = pd.read_csv(ebpf_csv, nrows=5000)
        df_sample.to_csv("/home/hammad/loghub/Linux/eBPF/eBPF_sample_spell.csv", index=False)
        parse_ebpf_logs("/home/hammad/loghub/Linux/eBPF/eBPF_sample_spell.csv", "/home/hammad/loghub/results/spell_ebpf")
