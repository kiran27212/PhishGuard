# 🛡️ PhishGuard – Phishing URL Detection System

**PhishGuard** is a Python-based cybersecurity application that analyzes URLs to identify potentially suspicious characteristics using a rule-based detection engine. It calculates a risk score, classifies URLs into different risk levels, and provides detailed explanations of the detected indicators.

The application is built using Streamlit and provides an interactive dashboard for URL scanning, scan history, and security analytics.

## 📸 Project Screenshots

### 1. Dashboard
![PhishGuard Dashboard](screenshots/Dashboard.png)

### 2. URL Scanner
![URL Scanner - 1](screenshots/URL%20Scanner%20-1.png)
![URL Scanner - 2](screenshots/URL%20Scanner%20-%202.png)

### 3. Scan History
![Scan History](screenshots/Scan%20History.png)

### 4. Analytics Dashboard
![Analytics - 1](screenshots/Analytics%20-%201.png)
![Analytics - 2](screenshots/Analytics%20-%202.png)
![Analytics - 3](screenshots/Analytics%20-%203.png)

## ✨ Key Features

- **URL Scanning:** Analyzes user-provided URLs for suspicious characteristics.
- **Risk Score Calculation:** Assigns a risk score between 0 and 100.
- **Risk Classification:** Categorizes URLs as Low Risk, Medium Risk, or High Risk.
- **Detection Explanation:** Displays detected indicators with their individual score contributions.
- **Scan History:** Automatically saves previous scan results in a CSV file.
- **Analytics Dashboard:** Visualizes scan statistics and risk distribution using interactive charts.
- **Dark and Light Themes:** Allows users to switch between different interface themes.
- **URL Validation:** Checks URL formats and handles invalid inputs.
- **Automated Testing:** Uses Python's unittest framework to verify detection functionality.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming and detection logic |
| Streamlit | Interactive web application |
| Pandas | Scan history and data processing |
| Plotly | Interactive charts and visualizations |
| Regular Expressions | URL pattern analysis |
| Python unittest | Automated testing |

## 🔍 URL Detection Techniques

PhishGuard uses multiple heuristic checks to identify potentially suspicious URLs:

1. **IP Address Detection:** Identifies URLs that use an IP address instead of a conventional domain name.
2. **URL Length Analysis:** Flags unusually long URLs.
3. **Suspicious Character Detection:** Checks for `@` symbols in URL locations that may cause confusion.
4. **URL Shortener Detection:** Identifies known URL-shortening services.
5. **Suspicious Keyword Detection:** Checks for words such as login, verify, account, password, and payment.
6. **Hyphen Analysis:** Checks for excessive hyphens in hostnames.
7. **Suspicious Extension Detection:** Flags selected domain extensions that deserve additional scrutiny.
8. **Punycode Detection:** Identifies encoded internationalized domain names that may be used deceptively.
9. **Subdomain Analysis:** Detects unusually deep hostname structures.
10. **HTTP Protocol Check:** Flags URLs using HTTP instead of HTTPS.

## 📊 Risk Classification

The detection engine calculates a score based on the suspicious patterns found in a URL.

| Risk Score | Risk Level |
|---|---|
| 0–20 | 🟢 Low Risk |
| 21–50 | 🟡 Medium Risk |
| 51–100 | 🔴 High Risk |

The final score is capped at 100.

## 📁 Project Structure

```text
PhishGuard/
│
├── app.py                  # Streamlit application and user interface
├── detector.py             # URL validation and risk detection engine
├── history.py              # Scan history management
├── test_detector.py        # Automated unit tests
├── requirements.txt        # Project dependencies
├── README.md               # Project documentation
├── .gitignore              # Files excluded from Git
│
└── screenshots/
    ├── Dashboard.png
    ├── URL Scanner -1.png
    ├── URL Scanner - 2.png
    ├── Scan History.png
    ├── Analytics - 1.png
    ├── Analytics - 2.png
    └── Analytics - 3.png
```

## ⚙️ Installation and Setup

Follow these steps to run PhishGuard on your local machine.

### 1. Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd PhishGuard
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with your actual GitHub repository URL.

### 2. Create a Virtual Environment

```bash
python3 -m venv venv
```

### 3. Activate the Virtual Environment

For macOS and Linux:

```bash
source venv/bin/activate
```

For Windows:

```bash
venv\Scripts\activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the Application

```bash
streamlit run app.py
```

The application will open in your default browser.

## 🧪 Running Automated Tests

PhishGuard includes automated unit tests to verify the URL detection engine.

Run the following command:

```bash
python -m unittest -v test_detector.py
```

The current test suite contains 8 tests covering:

- Normal URL analysis
- IP address detection
- Suspicious `@` symbol detection
- High-risk URL classification
- Empty URL validation
- Unsupported protocol handling
- Invalid port validation

## 🔐 Security and Privacy

- URL analysis is performed locally by the detection engine.
- The detector does not visit submitted URLs or make network requests.
- Scan history is stored locally in a CSV file.
- The scan history file is excluded from Git using `.gitignore`.

## ⚠️ Disclaimer

PhishGuard is an educational cybersecurity project that uses heuristic-based URL analysis. It does not connect to live threat-intelligence databases, verify website reputation, or guarantee that a URL is safe or malicious.

A risk classification is an indication for further investigation and should not be treated as a definitive security verdict.

## 🎯 Project Objective

The objective of PhishGuard is to understand phishing indicators, URL security analysis, risk assessment, Python development, and the implementation of an interactive cybersecurity application.

---

**Project Name:** PhishGuard  
**Domain:** Cybersecurity  
**Application:** Web-based Phishing URL Detection Tool  
**Framework:** Streamlit