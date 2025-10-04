import xml.etree.ElementTree as ET
import csv
import os
from collections import defaultdict, Counter

def parse_sysmon_to_csv(sysmon_file):
    events = []
    with open(sysmon_file, 'r') as f:
        for line_num, line in enumerate(f, 1):
            if line.strip().startswith('<Event'):
                try:
                    root = ET.fromstring(line.strip())
                    
                    # Extract System data
                    system = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}System')
                    event_id = system.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}EventID').text
                    time_created = system.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated').get('SystemTime')
                    computer = system.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Computer').text
                    
                    # Extract EventData
                    event_data = {}
                    for data in root.findall('.//{http://schemas.microsoft.com/win/2004/08/events/event}Data'):
                        name = data.get('Name')
                        value = data.text or ''
                        event_data[name] = value
                    
                    events.append({
                        'LineId': line_num,
                        'EventID': event_id,
                        'TimeCreated': time_created,
                        'Computer': computer,
                        **event_data
                    })
                except ET.ParseError:
                    continue
    
    return events

def create_template_for_event_type(event_id, events):
    """Create a template for a specific event type"""
    
    # Sysmon event type descriptions
    event_descriptions = {
        '1': 'Process Creation',
        '2': 'Process Changed',
        '3': 'Network Connection',
        '4': 'Sysmon Service State Changed',
        '5': 'Process Terminated',
        '6': 'Driver Loaded',
        '7': 'Image Loaded',
        '8': 'Create Remote Thread',
        '9': 'Raw Access Read',
        '10': 'Process Access',
        '11': 'File Create',
        '12': 'Registry Event (Object create and delete)',
        '13': 'Registry Event (Value Set)',
        '14': 'Registry Event (Key and Value Rename)',
        '15': 'File Create Stream Hash',
        '17': 'Pipe Created',
        '18': 'Pipe Connected',
        '19': 'WMI Event Filter',
        '20': 'WMI Event Consumer',
        '21': 'WMI Event Consumer To Filter',
        '22': 'DNS Event',
        '23': 'File Delete',
        '24': 'Clipboard Change',
        '25': 'Process Tampering',
        '26': 'File Delete Detected'
    }
    
    description = event_descriptions.get(event_id, f'Unknown Event {event_id}')
    
    if not events:
        return f"EventID {event_id}: {description} - No events found"
    
    # Get common fields across all events of this type
    sample_event = events[0]
    common_fields = set(sample_event.keys())
    
    # Find fields that vary vs stay constant
    varying_fields = set()
    constant_fields = {}
    
    for field in common_fields:
        if field in ['LineId', 'TimeCreated']:
            varying_fields.add(field)
            continue
            
        values = [str(event.get(field, '')) for event in events]
        unique_values = set(values)
        
        if len(unique_values) == 1:
            constant_fields[field] = list(unique_values)[0]
        else:
            varying_fields.add(field)
    
    # Build template string
    template_parts = []
    template_parts.append(f"EventID {event_id}")
    
    # Add key varying fields with wildcards
    key_fields = []
    if event_id == '1':  # Process Creation
        key_fields = ['Image', 'CommandLine', 'User']
    elif event_id == '3':  # Network Connection
        key_fields = ['Image', 'DestinationIp', 'DestinationPort', 'Protocol']
    elif event_id == '7':  # Image Loaded  
        key_fields = ['Image', 'ImageLoaded', 'Signed']
    elif event_id == '10':  # Process Access
        key_fields = ['SourceImage', 'TargetImage', 'GrantedAccess']
    elif event_id == '11':  # File Create
        key_fields = ['Image', 'TargetFilename']
    elif event_id == '23':  # File Delete
        key_fields = ['Image', 'TargetFilename']
    else:
        # Generic approach - pick most varying fields
        field_variance = {}
        for field in varying_fields:
            if field not in ['LineId', 'TimeCreated', 'Computer']:
                values = [str(event.get(field, '')) for event in events]
                field_variance[field] = len(set(values))
        
        # Get top 3 most varying fields
        key_fields = sorted(field_variance.keys(), key=lambda x: field_variance[x], reverse=True)[:3]
    
    for field in key_fields:
        if field in varying_fields and field != 'LineId':
            template_parts.append(f"{field}=<*>")
    
    return " ".join(template_parts)

def generate_sysmon_templates(parsed_events):
    templates = {}
    
    # Group by EventID first
    event_groups = defaultdict(list)
    for event in parsed_events:
        eid = event['EventID']
        event_groups[eid].append(event)
    
    # Create templates for each event type
    for event_id, events in event_groups.items():
        template = create_template_for_event_type(event_id, events)
        templates[f'S{event_id}'] = template
    
    return templates

def save_to_csv(events, templates, output_dir):
    """Save parsed events and templates to CSV files"""
    
    os.makedirs(output_dir, exist_ok=True)
    
    # Save structured events
    if events:
        all_fields = set()
        for event in events:
            all_fields.update(event.keys())
        
        structured_file = os.path.join(output_dir, 'Sysmon_structured.csv')
        with open(structured_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=sorted(all_fields))
            writer.writeheader()
            for event in events:
                writer.writerow(event)
        
        print(f"✓ Saved structured events to: {structured_file}")
    
    # Save templates
    templates_file = os.path.join(output_dir, 'Sysmon_templates.csv')
    with open(templates_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['EventId', 'EventTemplate'])
        for event_id, template in templates.items():
            writer.writerow([event_id, template])
    
    print(f"✓ Saved templates to: {templates_file}")

def main():
    # File paths
    sysmon_file = '../Sysmon.log'
    output_dir = './output'
    
    print("🔍 Parsing Sysmon XML logs...")
    
    # Parse Sysmon logs
    events = parse_sysmon_to_csv(sysmon_file)
    print(f"✓ Parsed {len(events)} events")
    
    # Show event type distribution
    event_counts = Counter(event['EventID'] for event in events)
    print(f"\n📊 Event Type Distribution:")
    for event_id, count in sorted(event_counts.items()):
        print(f"  EventID {event_id}: {count} events")
    
    # Generate templates
    print(f"\n🏗️  Generating templates...")
    templates = generate_sysmon_templates(events)
    print(f"✓ Generated {len(templates)} templates")
    
    # Save results
    print(f"\n💾 Saving results...")
    save_to_csv(events, templates, output_dir)
    
    print(f"\n✅ Complete! Check the {output_dir} directory for results.")
    
    # Show sample templates
    print(f"\n📝 Sample Templates Generated:")
    for i, (event_id, template) in enumerate(list(templates.items())[:5]):
        print(f"  {event_id}: {template}")

if __name__ == "__main__":
    main()
