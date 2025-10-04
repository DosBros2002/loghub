#!/usr/bin/env python3
"""
Drain Log Parser Implementation
Author: Assistant
Description: Implements the Drain algorithm for log template extraction
"""

import re
import pandas as pd
import hashlib
from collections import defaultdict
from typing import List, Dict, Tuple, Optional
import os
import csv

class LogCluster:
    def __init__(self, log_template: str, log_id: str):
        self.log_template = log_template
        self.log_ids = [log_id]
        self.size = 1
    
    def add_log_message(self, log_id: str):
        self.log_ids.append(log_id)
        self.size += 1
    
    def get_template(self) -> str:
        return self.log_template

class Node:
    def __init__(self, child_node=None, depth=0, digit_or_token=None):
        if child_node is None:
            child_node = dict()
        self.child_node = child_node
        self.depth = depth
        self.digit_or_token = digit_or_token
        self.cluster_ids = []

class Drain:
    def __init__(self, depth=4, sim_th=0.4, max_child=100, max_clusters=1000):
        """
        Initialize Drain parser
        
        Args:
            depth: depth of all leaf nodes
            sim_th: similarity threshold
            max_child: max number of children of an internal node
            max_clusters: max number of leaf nodes
        """
        self.depth = depth
        self.sim_th = sim_th
        self.max_child = max_child
        self.max_clusters = max_clusters
        
        self.root_node = Node()
        self.log_clusters = []
        self.id_to_cluster = {}
        
    def has_numbers(self, s: str) -> bool:
        """Check if string contains digits"""
        return bool(re.search(r'\d', s))
    
    def tree_search(self, root_node: Node, tokens: List[str]) -> Node:
        """Search for appropriate leaf node in parse tree"""
        current_depth = 1
        current_node = root_node.child_node.get(str(len(tokens)))
        
        if current_node is None:
            first_layer_node = Node(depth=1, digit_or_token=str(len(tokens)))
            root_node.child_node[str(len(tokens))] = first_layer_node
            current_node = first_layer_node
        
        current_depth += 1
        
        for token in tokens:
            # Add nodes to the tree
            if current_depth >= self.depth:
                break
                
            if current_depth > len(tokens):
                break
            
            key_token = token
            if self.has_numbers(token):
                key_token = "<*>"
            
            if key_token not in current_node.child_node:
                first_layer_node = Node(depth=current_depth, digit_or_token=key_token)
                current_node.child_node[key_token] = first_layer_node
                
            current_node = current_node.child_node[key_token]
            current_depth += 1
        
        return current_node
    
    def add_seq_to_tree(self, root_node: Node, log_cluster: LogCluster):
        """Add log cluster to tree"""
        tokens = log_cluster.log_template.split()
        token_count = len(tokens)
        
        first_layer_node = root_node.child_node.get(str(token_count))
        if first_layer_node is None:
            first_layer_node = Node(depth=1, digit_or_token=str(token_count))
            root_node.child_node[str(token_count)] = first_layer_node
        
        current_node = first_layer_node
        current_depth = 1
        
        for token in tokens:
            current_depth += 1
            if current_depth > self.depth:
                break
                
            key_token = token
            if self.has_numbers(token):
                key_token = "<*>"
            
            if key_token not in current_node.child_node:
                new_node = Node(depth=current_depth, digit_or_token=key_token)
                current_node.child_node[key_token] = new_node
                
            current_node = current_node.child_node[key_token]
        
        if len(log_cluster.log_ids) == 1:
            log_cluster_id = len(self.log_clusters)
            self.log_clusters.append(log_cluster)
            current_node.cluster_ids.append(log_cluster_id)
    
    def fast_match(self, cluster_ids: List[int], tokens: List[str]) -> Tuple[Optional[LogCluster], float]:
        """Fast match against existing clusters"""
        max_sim = -1.0
        max_cluster = None
        
        for cluster_id in cluster_ids:
            cluster = self.log_clusters[cluster_id]
            cur_sim = self.get_similarity(tokens, cluster.log_template.split())
            if cur_sim > max_sim:
                max_sim = cur_sim
                max_cluster = cluster
        
        return max_cluster, max_sim
    
    def get_similarity(self, tokens1: List[str], tokens2: List[str]) -> float:
        """Calculate similarity between two token lists"""
        if len(tokens1) != len(tokens2):
            return 0.0
        
        matching_tokens = 0
        for i in range(len(tokens1)):
            if tokens1[i] == tokens2[i]:
                matching_tokens += 1
        
        return float(matching_tokens) / len(tokens1)
    
    def create_template(self, tokens1: List[str], tokens2: List[str]) -> List[str]:
        """Create template by merging two token lists"""
        template = []
        
        for i in range(len(tokens1)):
            if tokens1[i] == tokens2[i]:
                template.append(tokens1[i])
            else:
                template.append("<*>")
        
        return template
    
    def add_log_message(self, content: str, log_id: str):
        """Add a log message to the parser"""
        content_tokens = content.strip().split()
        
        # Search the tree
        leaf_node = self.tree_search(self.root_node, content_tokens)
        
        # Fast match
        cluster, similarity = self.fast_match(leaf_node.cluster_ids, content_tokens)
        
        # Add log message to an existing cluster
        if cluster is not None and similarity >= self.sim_th:
            new_template = self.create_template(content_tokens, cluster.log_template.split())
            cluster.log_template = " ".join(new_template)
            cluster.add_log_message(log_id)
            self.id_to_cluster[log_id] = cluster
        
        # Add log message to a new cluster
        else:
            cluster_id = len(self.log_clusters)
            new_cluster = LogCluster(" ".join(content_tokens), log_id)
            self.log_clusters.append(new_cluster)
            self.id_to_cluster[log_id] = new_cluster
            leaf_node.cluster_ids.append(cluster_id)
            self.add_seq_to_tree(self.root_node, new_cluster)
    
    def parse(self, log_file: str, log_format: str = None) -> Dict:
        """Parse log file and return results"""
        print(f"🔍 Parsing {log_file} with Drain...")
        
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
                
                # Simple content extraction - can be enhanced based on log format
                content = line
                if log_format:
                    content = self._extract_content(line, log_format)
                
                self.add_log_message(content, str(log_id))
                log_id += 1
        
        # Generate results
        for i, cluster in enumerate(self.log_clusters):
            template_id = f"D{i+1}"
            results['templates'][template_id] = cluster.log_template
            
            for log_id in cluster.log_ids:
                results['structured_logs'].append({
                    'LogId': log_id,
                    'EventTemplate': cluster.log_template,
                    'EventId': template_id
                })
        
        results['parsing_stats'] = {
            'total_logs': log_id,
            'templates_found': len(self.log_clusters),
            'avg_cluster_size': sum(c.size for c in self.log_clusters) / len(self.log_clusters) if self.log_clusters else 0
        }
        
        print(f"✓ Found {len(self.log_clusters)} templates from {log_id} log messages")
        return results
    
    def _extract_content(self, line: str, log_format: str) -> str:
        """Extract log content based on format"""
        # Simple extraction - can be enhanced
        if 'sshd' in line:
            # For SSH logs, extract content after process info
            parts = line.split(': ', 1)
            return parts[1] if len(parts) > 1 else line
        return line

def parse_linux_logs(log_file: str, output_dir: str):
    """Parse Linux system logs using Drain"""
    drain = Drain(depth=4, sim_th=0.4)
    results = drain.parse(log_file)
    
    os.makedirs(output_dir, exist_ok=True)
    
    # Save templates
    templates_file = os.path.join(output_dir, 'drain_templates.csv')
    with open(templates_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['EventId', 'EventTemplate'])
        for event_id, template in results['templates'].items():
            writer.writerow([event_id, template])
    
    # Save structured logs
    structured_file = os.path.join(output_dir, 'drain_structured.csv')
    with open(structured_file, 'w', newline='', encoding='utf-8') as f:
        if results['structured_logs']:
            fieldnames = results['structured_logs'][0].keys()
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results['structured_logs'])
    
    print(f"✓ Drain results saved to {output_dir}")
    print(f"📊 Stats: {results['parsing_stats']}")
    
    return results

def parse_ebpf_logs(csv_file: str, output_dir: str):
    """Parse eBPF CSV logs using Drain"""
    print(f"🔍 Parsing eBPF logs: {csv_file}")
    
    # Read eBPF CSV
    df = pd.read_csv(csv_file)
    
    # Create log content from eBPF fields
    drain = Drain(depth=5, sim_th=0.3)  # Different params for structured data
    
    for idx, row in df.iterrows():
        if idx % 10000 == 0:
            print(f"  Processed {idx} events...")
        
        # Create log content from key fields
        content_parts = []
        if 'eventName' in row and pd.notna(row['eventName']):
            content_parts.append(f"event={row['eventName']}")
        if 'processName' in row and pd.notna(row['processName']):
            content_parts.append(f"process={row['processName']}")
        if 'returnValue' in row and pd.notna(row['returnValue']):
            content_parts.append(f"return={row['returnValue']}")
        if 'class' in row and pd.notna(row['class']):
            content_parts.append(f"class={row['class']}")
        
        content = " ".join(content_parts) if content_parts else f"event_row_{idx}"
        drain.add_log_message(content, str(idx))
    
    # Generate results
    results = {
        'templates': {},
        'structured_logs': [],
        'parsing_stats': {}
    }
    
    for i, cluster in enumerate(drain.log_clusters):
        template_id = f"E{i+1}"
        results['templates'][template_id] = cluster.log_template
        
        for log_id in cluster.log_ids:
            results['structured_logs'].append({
                'LogId': log_id,
                'EventTemplate': cluster.log_template,
                'EventId': template_id
            })
    
    results['parsing_stats'] = {
        'total_logs': len(df),
        'templates_found': len(drain.log_clusters),
        'avg_cluster_size': sum(c.size for c in drain.log_clusters) / len(drain.log_clusters) if drain.log_clusters else 0
    }
    
    # Save results
    os.makedirs(output_dir, exist_ok=True)
    
    templates_file = os.path.join(output_dir, 'ebpf_drain_templates.csv')
    with open(templates_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['EventId', 'EventTemplate'])
        for event_id, template in results['templates'].items():
            writer.writerow([event_id, template])
    
    structured_file = os.path.join(output_dir, 'ebpf_drain_structured.csv')
    with open(structured_file, 'w', newline='', encoding='utf-8') as f:
        if results['structured_logs']:
            fieldnames = results['structured_logs'][0].keys()
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results['structured_logs'])
    
    print(f"✓ eBPF Drain results saved to {output_dir}")
    print(f"📊 Stats: {results['parsing_stats']}")
    
    return results

if __name__ == "__main__":
    # Test with Linux logs
    print("🚀 Testing Drain Parser")
    
    # Test Linux logs
    linux_log = "/home/hammad/loghub/Linux/Linux_2k.log"
    if os.path.exists(linux_log):
        parse_linux_logs(linux_log, "/home/hammad/loghub/results/drain_linux")
    
    # Test eBPF logs
    ebpf_csv = "/home/hammad/loghub/Linux/eBPF/eBPF_csv.csv"
    if os.path.exists(ebpf_csv):
        print(f"\n⚠️  eBPF file is large ({221771} lines). Processing first 5000 lines...")
        # Read only first 5000 lines for demo
        df_sample = pd.read_csv(ebpf_csv, nrows=5000)
        df_sample.to_csv("/home/hammad/loghub/Linux/eBPF/eBPF_sample.csv", index=False)
        parse_ebpf_logs("/home/hammad/loghub/Linux/eBPF/eBPF_sample.csv", "/home/hammad/loghub/results/drain_ebpf")
