## Password Strength Analyzer

Educational tool for analyzing password security and strength. Includes password strength scoring, vulnerability detection, and dictionary attack simulation.

## Quick Start

```bash
sudo ./setup.sh
python3 password_analyzer.py
python3 password_dashboard.py
```

Visit `http://127.0.0.1:5000` to analyze passwords.

## Features

- Real-time password strength analysis with scoring (0-100)
- Character variety and pattern analysis
- Entropy calculation
- Common password detection
- Vulnerability identification (sequential chars, repeated chars, etc.)
- GPU crack time estimation
- Dictionary attack simulation
- Professional web dashboard
- JSON API for integration
- Detailed security reports

## Password Strength Scoring

Passwords are scored on 4 components (each 0-25):

- **Length Score:** Longer passwords get higher scores
- **Character Variety:** Uppercase, lowercase, digits, special characters
- **Pattern Score:** Penalizes sequential and repeated characters
- **Entropy Score:** Measures randomness and complexity

## Detection Methods

- Common password detection (25K+ known weak passwords)
- Sequential character detection (abc, 123, etc.)
- Repeated character detection (aaa, 111, etc.)
- Missing character type detection
- Weak password pattern identification

## Requirements

- Python 3.8+
- Flask 2.3+
- Flask-CORS 4.0+

## Installation

```bash
pip install -r requirements.txt
```

Or use automated setup:

```bash
chmod +x setup.sh
./setup.sh
```

## Usage

Run analyzer (command line):
```bash
python3 password_analyzer.py
```

Run web dashboard:
```bash
python3 password_dashboard.py
```

Then visit `http://127.0.0.1:5000`

## API Endpoints

POST `/api/analyze`

Request:
```json
{
  "password": "MyPassword123!"
}
```

Response:
```json
{
  "password": "***hidden***",
  "length": 14,
  "strength": "Strong",
  "overall_score": 85,
  "scores": {
    "length": 25,
    "character_variety": 25,
    "pattern": 20,
    "entropy": 15
  },
  "features": {
    "has_uppercase": true,
    "has_lowercase": true,
    "has_digits": true,
    "has_special": true,
    "is_common": false
  },
  "vulnerabilities": [],
  "crack_time": "10 years"
}
```

## Project Files

- `password_analyzer.py` - Core analyzer engine
- `password_dashboard.py` - Web dashboard
- `requirements.txt` - Dependencies
- `setup.sh` - Installation script

## Security Notes

Educational tool for learning about password security. Do NOT use for password cracking on systems you don't own. Dictionary attack feature is for authorized testing only.

## Password Strength Scale

- Very Weak: Score 0-25 (crackers in seconds)
- Weak: Score 25-40 (crackers in minutes)
- Fair: Score 40-60 (crackers in hours)
- Strong: Score 60-80 (crackers in days/weeks)
- Excellent: Score 80-100 (crackers in years/centuries)

## Crack Time Estimation

Estimates assume:
- GPU attack: 1 billion guesses/second
- Average case (not worst case)
- Modern hardware
- Single password instance

Real times may vary based on hardware and attack method.

## License

MIT License

---

**Status:** Production Ready | **Code:** Professional Grade
