# CodeDoctorAI 🩺

> Diagnoses your Code! An intelligent code health and diagnosis platform that detects bugs, security vulnerabilities, performance bottlenecks, and code quality issues across multiple programming languages.

## 🚀 Features

- **Multi-Language Support**: Python, C, C++, Java, JavaScript, TypeScript, C#, Go, Rust, and PHP.
- **Deep Code Analysis**:
  - 🔒 **Security Scanning**: Detects SQL injection, hardcoded secrets/API keys, insecure function calls (`eval`, `exec`), and unsafe operations.
  - ⚡ **Performance Diagnostics**: Identifies inefficient loops, unnecessary computations, and optimization opportunities.
  - 🛠️ **Quality & Style**: Flag antipatterns, bad practices, and maintainability issues.
- **AI-Powered Diagnostics**: Integrates with OpenAI models for automated code explanations, recommendations, and fixes.
- **Clean Interactive Web UI**: Real-time feedback, findings breakdown by severity, and clean visual dashboard.

---

## 📦 Getting Started

### Prerequisites

- Python 3.10+
- An OpenAI API key (optional for AI diagnosis features)

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/divyanshsrivastava1203/CodeDoctorAI.git
   cd CodeDoctorAI
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # On Windows
   python -m venv .venv
   .\.venv\Scripts\activate

   # On macOS/Linux
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   Create a `.env` file (or set your environment variable):
   ```bash
   OPENAI_API_KEY=your_openai_api_key_here
   ```

5. **Run the application:**
   ```bash
   python app.py
   ```
   Open your browser and visit [http://127.0.0.1:5000](http://127.0.0.1:5000).

---

## 🛠️ Tech Stack

- **Backend**: Python, Flask
- **Frontend**: HTML5, CSS3, Modern JavaScript
- **AI Integration**: OpenAI API
