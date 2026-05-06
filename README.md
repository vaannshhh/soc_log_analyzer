# SOC Log Analyzer Platform

A comprehensive Security Operations Center (SOC) Log Analyzer platform. This project is designed to ingest, parse, and analyze network flows and server logs in real-time. It features a RAG-powered AI assistant for log analysis, tamper-evident blockchain-based log storage, real-time threat intelligence, rule-based threat detection, and a web dashboard with role-based access control.

## 🚀 Features

- **Real-time Threat Detection:** A rule-based engine that automatically analyzes incoming logs for anomalies, DoS attacks, and Port Scans.
- **RAG-Powered AI Assistant:** Query your log data in natural language using Google's Gemini-2.5-Flash and ChromaDB. The AI understands the context of the ingested logs and provides targeted insights.
- **Tamper-Evident Blockchain Logging:** Cryptographic integrity auditing for all ingested logs. Any unauthorized modifications or deletions are detected instantly to ensure compliance and auditability.
- **Threat Intelligence & Auto-Blocking:** Automatically flags and blocks IP addresses exhibiting critical severity behaviors, populating a real-time Threat Intelligence dashboard.
- **Comprehensive Web Dashboard:** A user-friendly Flask-based interface offering data visualization, log searching, file uploads, and downloadable CSV reports.
- **Role-Based Access Control (RBAC):** Secure authentication system supporting `admin` and `user` roles to restrict access to sensitive endpoints and actions.
- **Honeypot & Log Shipper Simulation:** Includes a vulnerable server simulation (`vuln_server.py`) and a log shipper agent (`log_shipper.py`) to simulate real-world log generation and ingestion.

## 🛠️ Tech Stack

- **Backend:** Python, Flask, Pandas, NumPy
- **AI & Vector DB:** LangChain, Google Gemini API, ChromaDB
- **Frontend:** HTML, CSS, Vanilla JavaScript, Jinja2
- **Security:** Custom cryptographic blockchain, UUID, Python threading

## ⚙️ Setup and Installation

### Prerequisites
- Python 3.8+
- An active Google Gemini API Key

### Installation Steps

1. **Clone the repository:**
   ```bash
   git clone <your-repository-url>
   cd soc_log_analyzer
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   # Windows:
   .\venv\Scripts\activate
   # Linux/Mac:
   source venv/bin/activate
   ```

3. **Install the required dependencies:**
   Make sure you have installed the necessary Python packages.
   ```bash
   pip install flask pandas numpy chromadb langchain-google-genai python-dotenv
   ```

4. **Environment Variables:**
   Create a `.env` file in the root directory and add your Gemini API Key:
   ```env
   GEMINI_API_KEY="your_google_gemini_api_key_here"
   ```

## 🚀 Running the Platform (Windows)

The platform includes a convenient batch script to launch all services concurrently (the dashboard, the honeypot server, and the log shipper).

1. Execute the startup script:
   ```cmd
   .\start.bat
   ```

2. The script will open separate terminal windows for:
   - `app.py`: The main SOC dashboard running on `http://localhost:5000`
   - `vuln_server.py`: A vulnerable server / honeypot simulation
   - `log_shipper.py`: The agent shipping logs to the analyzer

### Manual Startup (Cross-Platform)
If you prefer not to use the batch file or are on Linux/Mac, you can run the components manually in separate terminals:
```bash
python app.py
python vuln_server.py
python log_shipper.py
```

## 🔐 Default Credentials

Access the dashboard at `http://localhost:5000` with the following default accounts:

- **Admin Account:** Username: `vansh` | Password: `admin`
- **User Account:** Username: `user` | Password: `user`

## 📂 Project Structure

- `app.py`: Main Flask application handling routes, API endpoints, and platform state.
- `start.bat`: Startup script to launch all services.
- `modules/`: Contains core logic modules:
  - `rule_engine.py`: Threat detection rules.
  - `rag_engine.py`: AI Assistant logic using LangChain and ChromaDB.
  - `tamper_evident.py` & `chain_store.py`: Blockchain logic for log integrity.
  - `normalizer.py`: Log parsing and standardization.
  - `report_gen.py`: CSV report generation.
- `templates/` & `static/`: Frontend HTML, CSS, and JS files.
- `data/`: Local storage for the Vector DB, uploaded files, and blockchain JSON.

## 🤝 Contributing
Contributions, issues, and feature requests are welcome! Feel free to check the issues page.
