import pandas as pd
import re

def normalize_logs(df, is_raw_text=False):
    """
    Normalizes any structured or unstructured log DataFrame into a standard SIEM schema.
    Appends standard keys: normalized_source_ip, normalized_dest_port, normalized_protocol, 
    normalized_log_type, normalized_action
    """
    normalized_data = []

    for _, row in df.iterrows():
        # Retain original keys
        norm_row = row.to_dict()
            
        # Defaults
        source_ip = 'Unknown IP'
        dest_port = 'Unknown Port'
        protocol = 'Unknown'
        timestamp = row.get('simulated_timestamp', '')
        log_type = 'Unknown Log'
        action_status = ''
        raw_log = str(row.get('raw_log', ''))
        
        # 1. Structured Network Flows (CICIDS)
        if not is_raw_text and 'Source IP' in row:
            source_ip = str(row.get('Source IP', 'Unknown IP'))
            dest_port = str(row.get('Destination Port', 'Unknown Port'))
            protocol = str(row.get('Protocol', 'Unknown'))
            log_type = 'Network Flow'
            if source_ip == '0' or source_ip == 'nan': source_ip = 'Unknown IP'
            if dest_port == '0.0' or dest_port == 'nan': dest_port = 'Unknown Port'
            
        # 2. Unstructured Text Logs
        if (is_raw_text or 'raw_log' in row) and raw_log != 'nan' and raw_log != '':
            log_type = 'Unstructured Text'
            # Extract IP
            ip_match = re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw_log)
            if ip_match:
                source_ip = ip_match.group(0)
                
            # Try to identify common application logs
            lower_log = raw_log.lower()
            if 'sshd' in lower_log or 'authentication' in lower_log:
                log_type = 'Auth Log'
                if 'failed password' in lower_log:
                    action_status = 'failed_login'
                elif 'accepted password' in lower_log:
                    action_status = 'successful_login'
            elif 'apache' in lower_log or 'nginx' in lower_log or 'http/' in lower_log:
                log_type = 'Web Access Log'
                status_match = re.search(r'\s([2-5]\d{2})\s', raw_log)
                if status_match:
                    action_status = f"HTTP_{status_match.group(1)}"
            
        # Set normalized standard fields
        norm_row['normalized_source_ip'] = source_ip
        norm_row['normalized_dest_port'] = dest_port
        norm_row['normalized_protocol'] = protocol
        norm_row['normalized_log_type'] = log_type
        norm_row['normalized_action'] = action_status
        norm_row['normalized_timestamp'] = timestamp
        
        normalized_data.append(norm_row)
        
    return pd.DataFrame(normalized_data)
