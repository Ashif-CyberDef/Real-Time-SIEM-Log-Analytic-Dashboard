# Real-Time SIEM & Multi-Source Log Analytic Dashboard

## 🛡️ Project Overview
This project is a lightweight **Security Information and Event Management (SIEM)** tool designed for Linux environments. It centralizes system logs (like `auth.log`), parses them using Regular Expressions, and provides a real-time dashboard for "Blue Team" security monitoring.

## ✨ Key Features
* **Real-Time Log Ingestion:** Uses Python Sockets to stream logs from multiple sources.
* **Universal Regex Parser:** Converts unstructured text into structured, searchable data.
* **Heuristic Triage:** Automatically classifies threats as High, Medium, or Low risk.
* **Interactive Forensic View:** Click an alert to see detailed frequency analysis and mitigation steps.

## 🛠️ Tech Stack
* **Language:** Python 3.x
* **Data Analysis:** Pandas, NumPy
* **Visualization:** Matplotlib
* **Networking:** Socket Programming
* **Platform:** Kali Linux / Ubuntu

## 🚀 Installation & Setup
1. **Clone the repository:**
```bash
   git clone [https://github.com/Ashif-CyberDef/Real-Time-SIEM-Log-Analytic-Dashboard.git](https://github.com/Ashif-CyberDef/Real-Time-SIEM-Log-Analytic-Dashboard.git)
   cd Real-Time-SIEM-Log-Analytic-Dashboard
