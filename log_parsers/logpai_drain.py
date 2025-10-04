from logpai.Drain import LogParser
import os

def parse_with_logpai_drain(log_file: str):
    """Parse using logpai Drain implementation"""
    
    input_dir = os.path.dirname(log_file)
    filename = os.path.basename(log_file)
    output_dir = "/home/hammad/loghub/results/logpai_drain"
    
    # Initialize parser
    parser = LogParser(
        log_format='<Content>',  # For unstructured logs
        indir=input_dir,
        outdir=output_dir,
        depth=4,      # Tree depth
        st=0.4,       # Similarity threshold
        rex=[]        # Regular expressions for preprocessing
    )
    
    # Parse the log file
    parser.parse(filename)
    
    print(f"✓ Results saved to {output_dir}")

# Test
linux_log = "/home/hammad/loghub/Windows/Sysmon/Sysmon.log"
parse_with_logpai_drain(linux_log)