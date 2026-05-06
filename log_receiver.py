# log_receiver.py

import socket
import datetime

HOST = '0.0.0.0'  # Listen on all available network interfaces
PORT = 9999       # The port clients will send logs to
LOG_FILE_PATH = 'incoming_logs.txt' # The file where received logs are stored

print(f"--- SIEM Log Receiver Starting ---")
print(f"Listening on {HOST}:{PORT}")
print(f"Writing logs to: {LOG_FILE_PATH}")
print("----------------------------------")

def start_receiver():
    """Binds to the port and continuously receives log data."""
    
    # Create a TCP/IP socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        
        # This option allows the socket to be reused immediately after closing
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            s.bind((HOST, PORT))
        except Exception as e:
            print(f"[ERROR] Could not bind to port {PORT}. Check if another service is using it.")
            print(f"Details: {e}")
            return
            
        s.listen(5) # Allow up to 5 queued connections
        print("Waiting for client connection...")

        while True:
            try:
                # Accept a connection
                conn, addr = s.accept()
                print(f"\n[CONNECTION] Connected by {addr[0]}:{addr[1]} at {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                
                with conn:
                    while True:
                        # Receive data in 1024 byte chunks
                        data = conn.recv(1024)
                        if not data:
                            # Client closed the connection
                            break
                        
                        log_line = data.decode('utf-8').strip()
                        
                        # Add a simple prefix (optional) to show the source IP in the file
                        formatted_log = f"{addr[0]}|{log_line}"
                        
                        # Write received log data to the file
                        with open(LOG_FILE_PATH, 'a', encoding='utf-8') as log_file:
                            log_file.write(formatted_log + '\n')
                            
                        # Optional: Print to console for real-time monitoring
                        # print(f"  -> {log_line}")

            except ConnectionResetError:
                print(f"[DISCONNECT] Connection forcibly closed by client {addr[0]}.")
            except KeyboardInterrupt:
                print("\nReceiver manually shut down.")
                break
            except Exception as e:
                print(f"[CRITICAL ERROR] {e}")
                break

if __name__ == "__main__":
    start_receiver()
