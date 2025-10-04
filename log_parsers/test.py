#!/usr/bin/env python3
"""
Fixed Log Parser Test
"""

def test_drain3():
    try:
        from drain3 import TemplateMiner
        
        # Test with sample log messages
        template_miner = TemplateMiner()
        
        sample_logs = [
            "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4",
            "Jun 14 15:16:02 combo sshd(pam_unix)[19937]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=192.168.1.100",
            "Jun 15 02:04:59 combo sshd(pam_unix)[20882]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=10.0.0.1 user=root"
        ]
        
        print("🧪 Testing Drain3 with sample logs:")
        for i, log in enumerate(sample_logs):
            result = template_miner.add_log_message(log)
            print(f"Log {i+1}:")
            print(f"  Original: {log}")
            print(f"  Template: {result['template_mined']}")
            print(f"  Cluster ID: {result['cluster_id']}")
            # The API uses 'change_type' instead of 'parameter_list' in some versions
            if 'parameter_list' in result:
                print(f"  Parameters: {result['parameter_list']}")
            elif 'change_type' in result:
                print(f"  Change Type: {result['change_type']}")
            print(f"  Result keys: {list(result.keys())}")  # Debug info
            print()
        
        return True
        
    except ImportError:
        print("❌ Drain3 not installed. Run: pip install drain3")
        return False
    except Exception as e:
        print(f"❌ Drain3 error: {e}")
        return False

def test_logpai():
    try:
        from logpai.Drain import LogParser
        print("✓ Logpai available")
        return True
    except ImportError:
        print("❌ Logpai not installed. Run: pip install logpai")
        return False

def parse_linux_logs_simple():
    """Simple working example with your Linux logs"""
    try:
        from drain3 import TemplateMiner
        import os
        
        linux_log = "/home/hammad/loghub/Linux/Linux_2k.log"
        if not os.path.exists(linux_log):
            print(f"❌ File not found: {linux_log}")
            return
        
        print(f"🔍 Parsing {linux_log} with Drain3...")
        
        template_miner = TemplateMiner()
        templates = {}
        log_count = 0
        
        with open(linux_log, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                    
                result = template_miner.add_log_message(line)
                cluster_id = result['cluster_id']
                template = result['template_mined']
                
                if cluster_id not in templates:
                    templates[cluster_id] = {
                        'template': template,
                        'count': 0,
                        'examples': []
                    }
                
                templates[cluster_id]['count'] += 1
                if len(templates[cluster_id]['examples']) < 3:
                    templates[cluster_id]['examples'].append(line)
                
                log_count += 1
                
                if log_count % 500 == 0:
                    print(f"  Processed {log_count} logs, found {len(templates)} templates")
        
        print(f"\n✅ Parsing complete!")
        print(f"📊 Total logs: {log_count}")
        print(f"📊 Unique templates: {len(templates)}")
        
        print(f"\n🎯 Top 10 Templates:")
        sorted_templates = sorted(templates.items(), key=lambda x: x[1]['count'], reverse=True)
        
        for i, (cluster_id, data) in enumerate(sorted_templates[:10]):
            print(f"\n{i+1}. Cluster {cluster_id} ({data['count']} occurrences):")
            print(f"   Template: {data['template']}")
            if data['examples']:
                print(f"   Example: {data['examples'][0][:100]}...")
        
        return templates
        
    except Exception as e:
        print(f"❌ Error parsing logs: {e}")
        return None

if __name__ == "__main__":
    print("🚀 Testing Log Parsing Libraries")
    print("=" * 40)
    
    drain3_ok = test_drain3()
    logpai_ok = test_logpai()
    
    if drain3_ok:
        print("\n" + "="*50)
        print("🐧 Testing with your Linux logs:")
        templates = parse_linux_logs_simple()
    
    if drain3_ok or logpai_ok:
        print("\n✅ Ready to parse your logs!")
        print("\n📂 Your log files:")
        print("  - Linux: /home/hammad/loghub/Linux/Linux_2k.log")
        print("  - eBPF: /home/hammad/loghub/Linux/eBPF/eBPF_csv.csv") 
        print("  - Windows: /home/hammad/loghub/Windows/Sysmon/Sysmon_structured.csv")
    else:
        print("\n❌ Please install required libraries first:")
        print("  pip install drain3 logpai pandas")