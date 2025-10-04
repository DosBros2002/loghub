#!/usr/bin/env python3
"""
Simple Working Drain3 Parser for All Datasets
"""

from drain3 import TemplateMiner
import pandas as pd
import os

def quick_parse_linux():
    """Quick parse of Linux logs"""
    print("Parsing Linux logs...")
    
    log_file = "/home/hammad/loghub/Linux/Linux_2k.log"
    template_miner = TemplateMiner()
    results = []
    
    with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
        for log_id, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            
            result = template_miner.add_log_message(line)
            results.append({
                'LogId': log_id,
                'Template': result['template_mined'],
                'ClusterId': result['cluster_id']
            })
    
    # Save results
    output_dir = "/home/hammad/loghub/results/quick_linux"
    os.makedirs(output_dir, exist_ok=True)
    
    df = pd.DataFrame(results)
    df.to_csv(f"{output_dir}/parsed_logs.csv", index=False)
    
    # Show template statistics
    template_stats = df.groupby('ClusterId')['Template'].first().reset_index()
    template_counts = df['ClusterId'].value_counts().reset_index()
    template_counts.columns = ['ClusterId', 'Count']
    
    merged = template_stats.merge(template_counts, on='ClusterId').sort_values('Count', ascending=False)
    merged.to_csv(f"{output_dir}/templates.csv", index=False)
    
    print(f"Linux: {len(results)} logs → {len(template_stats)} templates")
    print(f"Saved to: {output_dir}")
    
    # Show top 5 templates
    print("Top 5 templates:")
    for i, row in merged.head().iterrows():
        print(f"  {i+1}. [{row['Count']} logs] {row['Template'][:80]}...")
    
    return merged

def quick_parse_ebpf(sample_size=10000):
    """Quick parse of eBPF logs"""
    print(f"\nParsing eBPF logs (sample: {sample_size})...")
    
    csv_file = "/home/hammad/loghub/Linux/eBPF/eBPF_csv.csv"
    df = pd.read_csv(csv_file, nrows=sample_size)
    
    template_miner = TemplateMiner()
    results = []
    
    for idx, row in df.iterrows():
        if idx % 5000 == 0:
            print(f"   Processed {idx}/{len(df)} events...")
        
        # Create simple content
        syscall = row.get('eventName', 'unknown')
        process = row.get('processName', 'unknown')
        status = 'success' if row.get('returnValue', -1) == 0 else 'error'
        
        content = f"syscall={syscall} process={process} status={status}"
        
        result = template_miner.add_log_message(content)
        results.append({
            'LogId': idx,
            'Template': result['template_mined'],
            'ClusterId': result['cluster_id'],
            'Syscall': syscall,
            'Process': process
        })
    
    # Save results
    output_dir = "/home/hammad/loghub/results/quick_ebpf"
    os.makedirs(output_dir, exist_ok=True)
    
    df_results = pd.DataFrame(results)
    df_results.to_csv(f"{output_dir}/parsed_logs.csv", index=False)
    
    # Template statistics
    template_stats = df_results.groupby('ClusterId')['Template'].first().reset_index()
    template_counts = df_results['ClusterId'].value_counts().reset_index()
    template_counts.columns = ['ClusterId', 'Count']
    
    merged = template_stats.merge(template_counts, on='ClusterId').sort_values('Count', ascending=False)
    merged.to_csv(f"{output_dir}/templates.csv", index=False)
    
    print(f"eBPF: {len(results)} events → {len(template_stats)} templates")
    print(f"Saved to: {output_dir}")
    
    # Show top 5 templates
    print("Top 5 templates:")
    for i, row in merged.head().iterrows():
        print(f"  {i+1}. [{row['Count']} events] {row['Template']}")
    
    return merged

def quick_parse_windows():
    """Quick parse of Windows logs"""
    print(f"\nParsing Windows Sysmon logs...")
    
    csv_file = "/home/hammad/loghub/Windows/Sysmon/Sysmon_structured.csv"
    
    if not os.path.exists(csv_file):
        print(f"File not found: {csv_file}")
        return None
    
    df = pd.read_csv(csv_file)
    template_miner = TemplateMiner()
    results = []
    
    for idx, row in df.iterrows():
        if idx % 1000 == 0:
            print(f"   Processed {idx}/{len(df)} events...")
        
        # Create simple content
        event_id = row.get('EventID', 'unknown')
        computer = str(row.get('Computer', 'unknown')).lower()
        
        # Simplify computer names
        if 'win-dc' in computer:
            comp_type = 'domain_controller'
        elif 'win-host' in computer:
            comp_type = 'workstation'
        else:
            comp_type = 'unknown'
        
        content = f"EventID={event_id} computer={comp_type}"
        
        result = template_miner.add_log_message(content)
        results.append({
            'LogId': idx,
            'Template': result['template_mined'],
            'ClusterId': result['cluster_id'],
            'EventID': event_id,
            'ComputerType': comp_type
        })
    
    # Save results
    output_dir = "/home/hammad/loghub/results/quick_windows"
    os.makedirs(output_dir, exist_ok=True)
    
    df_results = pd.DataFrame(results)
    df_results.to_csv(f"{output_dir}/parsed_logs.csv", index=False)
    
    # Template statistics
    template_stats = df_results.groupby('ClusterId')['Template'].first().reset_index()
    template_counts = df_results['ClusterId'].value_counts().reset_index()
    template_counts.columns = ['ClusterId', 'Count']
    
    merged = template_stats.merge(template_counts, on='ClusterId').sort_values('Count', ascending=False)
    merged.to_csv(f"{output_dir}/templates.csv", index=False)
    
    print(f"Windows: {len(results)} events → {len(template_stats)} templates")
    print(f"Saved to: {output_dir}")
    
    # Show top 5 templates
    print("Top 5 templates:")
    for i, row in merged.head().iterrows():
        print(f"  {i+1}. [{row['Count']} events] {row['Template']}")
    
    return merged

def main():
    print("Quick Drain3 Parser for All Datasets")
    print("=" * 50)
    
    # Parse all datasets
    try:
        linux_results = quick_parse_linux()
    except Exception as e:
        print(f"Linux parsing failed: {e}")
    
    try:
        ebpf_results = quick_parse_ebpf(sample_size=15000)
    except Exception as e:
        print(f"eBPF parsing failed: {e}")
    
    try:
        windows_results = quick_parse_windows()
    except Exception as e:
        print(f"Windows parsing failed: {e}")
    
    print(f"\nAll parsing complete!")
    print(f"Check results in: /home/hammad/loghub/results/quick_*/")

if __name__ == "__main__":
    main()