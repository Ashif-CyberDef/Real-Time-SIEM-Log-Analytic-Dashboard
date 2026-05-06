import pandas as pd
import matplotlib.pyplot as plt
import re
import os
import time
from datetime import datetime

# --- CONFIGURATION ---
LOG_FILE_PATH = 'incoming_logs.txt'
plt.style.use('dark_background')
plt.ion() 

# Global state
selected_detail = "Click a row to initiate Deep Investigation..."
investigation_report = "Investigation Engine: Idle"
scroll_index = 0  

fig = plt.figure(figsize=(16, 11), facecolor='#0A0A0A')
grid = plt.GridSpec(5, 1, height_ratios=[0.3, 3, 2.2, 1.0, 0.4], hspace=0.6)

ax_status = fig.add_subplot(grid[0])
ax_pie    = fig.add_subplot(grid[1])
ax_table  = fig.add_subplot(grid[2])
ax_investigation = fig.add_subplot(grid[3]) 
ax_detail = fig.add_subplot(grid[4]) 

# Universal Regex for multiple log formats
D_PATTERN = re.compile(
    r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})'
    r'.*?:\s+(?P<message>.*)' 
)

def classify_severity(message):
    msg = message.lower()
    if any(x in msg for x in ['metasploit', 'msf', 'root', 'error', 'fail', 'denied']): return 'High'
    elif any(x in msg for x in ['updated', 'install', 'manual', 'sudo']): return 'Medium'
    return 'Low'

def run_deep_investigation(log_entry, full_df):
    msg = log_entry['full_message']
    occurrence_count = len(full_df[full_df['full_message'] == msg])
    risk_score = 0
    findings = []
    
    if any(x in msg.lower() for x in ['root', 'metasploit']):
        risk_score += 80
        findings.append("CRITICAL: Privileged tool detected.")
    if occurrence_count == 1:
        risk_score += 15
        findings.append("ANOMALY: Unique event.")
    
    return f"🔍 INVESTIGATION | RISK: {min(risk_score, 100)}/100 | Count: {occurrence_count} | {' | '.join(findings)}"

# --- IMPROVED SCROLLING LOGIC ---
def on_key(event):
    global scroll_index
    df_len = len(get_data())
    if event.key == 'up':
        # Don't scroll further than the total logs available
        if scroll_index < (df_len - 5):
            scroll_index += 1
    elif event.key == 'down':
        # Don't scroll below the most recent logs
        if scroll_index > 0:
            scroll_index -= 1

def on_click(event):
    global selected_detail, investigation_report
    if event.inaxes == ax_table:
        y_click = event.ydata
        if y_click is not None:
            row_idx = int((1 - y_click) * 5)
            df_temp = get_data()
            if not df_temp.empty:
                # View matching the table display
                start = max(0, len(df_temp) - 5 - scroll_index)
                display_df = df_temp.iloc[start:start+5][::-1]
                if 0 <= row_idx < len(display_df):
                    log_entry = display_df.iloc[row_idx]
                    selected_detail = f"EVENT: {log_entry['full_message']}"
                    investigation_report = run_deep_investigation(log_entry, df_temp)

fig.canvas.mpl_connect('button_press_event', on_click)
fig.canvas.mpl_connect('key_press_event', on_key)

def get_data():
    if not os.path.exists(LOG_FILE_PATH): return pd.DataFrame()
    parsed = []
    with open(LOG_FILE_PATH, 'r', encoding='utf-8') as f:
        for line in f:
            clean_line = line.split('|')[-1] if '|' in line else line
            log_source = "System"
            if "auth" in line.lower(): log_source = "Security/Auth"
            elif "syslog" in line.lower(): log_source = "Kernel/OS"
            elif "alternatives" in line.lower(): log_source = "Software/Pkg"

            match = D_PATTERN.search(clean_line.strip())
            if match:
                data = match.groupdict()
                data['full_message'] = data['message']
                data['severity'] = classify_severity(data['message'])
                data['source'] = log_source 
                data['short_msg'] = (data['message'][:50] + '...') if len(data['message']) > 50 else data['message']
                parsed.append(data)
    return pd.DataFrame(parsed)

try:
    while True:
        df = get_data()
        current_time = datetime.now().strftime("%H:%M:%S")
        
        ax_status.clear(); ax_status.axis('off')
        ax_status.text(0.5, 0.5, f"● SIEM MONITOR | LOGS: {len(df)} | SCROLL POS: {scroll_index} | {current_time}", 
                       color='#00FF00', ha='center', weight='bold', bbox=dict(facecolor='#1A1A1A', edgecolor='#333333'))

        if not df.empty:
            # 1. PIE CHART (No changes needed here)
            ax_pie.clear()
            counts = df['severity'].value_counts()
            colors = {'High': '#FF3B30', 'Medium': '#FFCC00', 'Low': '#34C759'}
            ax_pie.pie(counts, labels=counts.index, autopct='%1.1f%%', colors=[colors.get(x) for x in counts.index])
            ax_pie.set_title("THREAT EXPOSURE (GLOBAL)")

            # 2. UPDATED TABLE: "Newest at Top" + All Columns
            ax_table.clear(); ax_table.axis('off')
            
            # --- SORTING LOGIC ---
            # We want the newest logs (end of the list) to be at the top.
            # 1. Take the full dataframe and reverse it so the newest is at index 0
            reversed_df = df.iloc[::-1].reset_index(drop=True)
            
            # 2. Apply the scroll index to the reversed list
            # If scroll_index is 0, we see rows 0 to 5 (the very newest logs)
            start_pos = scroll_index
            end_pos = scroll_index + 5
            display_df = reversed_df.iloc[start_pos:end_pos]
            
            # 3. Create Table
            table_vals = display_df[['timestamp', 'source', 'severity', 'short_msg']].values
            table = ax_table.table(
                cellText=table_vals, 
                colLabels=['TIME', 'SOURCE', 'RISK', 'SUMMARY'], 
                loc='center', bbox=[0, 0, 1, 1]
            )
            
            table.auto_set_font_size(False)
            table.set_fontsize(9)
            
            # 4. STYLING (Same as before, ensuring risk colors appear)
            for (row, col), cell in table.get_celld().items():
                cell.set_edgecolor('#333333')
                if row == 0:
                    cell.set_facecolor('#222222')
                else:
                    cell.set_facecolor('#0D0D0D')
                    if col == 2: # RISK Column
                        sev = display_df.iloc[row-1]['severity']
                        cell.get_text().set_color(colors.get(sev))
                        cell.get_text().set_weight('bold')
                    if col == 1: # SOURCE Column
                        cell.get_text().set_color('#00CCFF')

            # 3. INVESTIGATION & DETAIL PANELS
            ax_investigation.clear(); ax_investigation.axis('off')
            ax_investigation.text(0.01, 0.5, investigation_report, color='#FFCC00', fontsize=10, 
                                  wrap=True, bbox=dict(facecolor='#1E1E1E', edgecolor='#FFCC00', pad=10))

            ax_detail.clear(); ax_detail.axis('off')
            ax_detail.text(0, 0.5, selected_detail, color='#00CCFF', fontsize=8, wrap=True)

            plt.draw()
            plt.pause(0.5)
        time.sleep(1)
except KeyboardInterrupt:
    print("Dashboard Offline.")
