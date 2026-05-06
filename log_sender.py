# log_sender.py - Adapted for Localhost Testing
import socket
import time

# Use the loopback address (localhost) since the receiver is on the same machine
SERVER_HOST = '127.0.0.1' 
SERVER_PORT = 9999
LOG_FILE_PATH = '/var/log/alternatives.log' # Path to the dummy log file

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    try:
        s.connect((SERVER_HOST, SERVER_PORT))
        print(f"Connected to {SERVER_HOST}:{SERVER_PORT}. Starting to send logs...")
        
        # Read the entire log file to send existing data
        with open(LOG_FILE_PATH, 'r') as f:
            for line in f:
                s.sendall(line.encode('utf-8'))
                print(f"Sent: {line.strip()}")
                time.sleep(0.1) # Small delay to simulate real traffic
            
            # Keep the connection open to simulate tailing (monitoring for new lines)
            print("Finished sending initial batch. Waiting for new lines in log file...")
            while True:
                line = f.readline()
                if not line:
                    time.sleep(1) # Wait for new log lines to be written
                    continue
                
                s.sendall(line.encode('utf-8'))
                print(f"Sent: {line.strip()}")
                time.sleep(0.1)

    except ConnectionRefusedError:
        print("Connection failed. **Is log_receiver.py running in another terminal?**")
    except KeyboardInterrupt:
        print("\nSender manually shut down.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
