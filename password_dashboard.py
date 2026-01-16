#!/usr/bin/env python3
"""
Password Analyzer Web Dashboard
Real-time password strength visualization
"""

from flask import Flask, render_template_string, request, jsonify
from flask_cors import CORS
from password_analyzer import PasswordStrengthAnalyzer, DictionaryAttack
import json

app = Flask(__name__)
CORS(app)

analyzer = PasswordStrengthAnalyzer()

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Password Strength Analyzer</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: #333;
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 1000px;
            margin: 0 auto;
        }
        
        header {
            background: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        
        h1 {
            color: #667eea;
            margin-bottom: 10px;
        }
        
        .input-section {
            background: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        
        .input-group {
            margin-bottom: 20px;
        }
        
        label {
            display: block;
            margin-bottom: 8px;
            color: #333;
            font-weight: bold;
        }
        
        input[type="password"], input[type="text"] {
            width: 100%;
            padding: 12px;
            border: 2px solid #ddd;
            border-radius: 4px;
            font-size: 16px;
            transition: border 0.3s;
        }
        
        input[type="password"]:focus, input[type="text"]:focus {
            outline: none;
            border-color: #667eea;
        }
        
        button {
            background: #667eea;
            color: white;
            border: none;
            padding: 12px 30px;
            border-radius: 4px;
            cursor: pointer;
            font-weight: bold;
            font-size: 16px;
            transition: background 0.3s;
        }
        
        button:hover {
            background: #764ba2;
        }
        
        .show-password {
            margin-top: 10px;
        }
        
        .show-password input[type="checkbox"] {
            margin-right: 8px;
        }
        
        .results {
            background: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            display: none;
        }
        
        .results.show {
            display: block;
        }
        
        .strength-meter {
            height: 30px;
            background: #eee;
            border-radius: 4px;
            overflow: hidden;
            margin: 20px 0;
        }
        
        .strength-bar {
            height: 100%;
            transition: width 0.3s;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: bold;
        }
        
        .strength-bar.very-weak {
            width: 20%;
            background: #d32f2f;
        }
        
        .strength-bar.weak {
            width: 40%;
            background: #f57c00;
        }
        
        .strength-bar.fair {
            width: 60%;
            background: #fbc02d;
        }
        
        .strength-bar.strong {
            width: 80%;
            background: #7cb342;
        }
        
        .strength-bar.excellent {
            width: 100%;
            background: #388e3c;
        }
        
        .score-box {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }
        
        .score-item {
            background: #f5f5f5;
            padding: 15px;
            border-radius: 4px;
            border-left: 4px solid #667eea;
        }
        
        .score-item h4 {
            color: #333;
            margin-bottom: 8px;
        }
        
        .score-value {
            font-size: 24px;
            font-weight: bold;
            color: #667eea;
        }
        
        .vulnerabilities {
            background: #ffebee;
            padding: 20px;
            border-radius: 4px;
            margin: 20px 0;
        }
        
        .vulnerabilities h3 {
            color: #d32f2f;
            margin-bottom: 10px;
        }
        
        .vuln-item {
            color: #c62828;
            margin: 8px 0;
        }
        
        .vuln-item:before {
            content: "✗ ";
            font-weight: bold;
        }
        
        .features {
            background: #e8f5e9;
            padding: 20px;
            border-radius: 4px;
            margin: 20px 0;
        }
        
        .features h3 {
            color: #2e7d32;
            margin-bottom: 10px;
        }
        
        .feature-item {
            margin: 8px 0;
        }
        
        .feature-yes {
            color: #388e3c;
        }
        
        .feature-no {
            color: #d32f2f;
        }
        
        .feature-yes:before {
            content: "✓ ";
            font-weight: bold;
        }
        
        .feature-no:before {
            content: "✗ ";
            font-weight: bold;
        }
        
        .recommendations {
            background: #e3f2fd;
            padding: 20px;
            border-radius: 4px;
            margin: 20px 0;
        }
        
        .recommendations h3 {
            color: #1565c0;
            margin-bottom: 10px;
        }
        
        .rec-item {
            color: #0d47a1;
            margin: 8px 0;
        }
        
        .rec-item:before {
            content: "→ ";
            font-weight: bold;
        }
        
        .crack-time {
            background: #fff3e0;
            padding: 20px;
            border-radius: 4px;
            margin: 20px 0;
            border-left: 4px solid #f57c00;
        }
        
        .crack-time h3 {
            color: #f57c00;
            margin-bottom: 10px;
        }
        
        .crack-time p {
            font-size: 18px;
            color: #333;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Password Strength Analyzer</h1>
            <p>Analyze password security and strength. Educational tool for learning password security.</p>
        </header>
        
        <div class="input-section">
            <div class="input-group">
                <label for="password">Enter Password to Analyze:</label>
                <input type="password" id="password" placeholder="Enter your password">
            </div>
            
            <div class="show-password">
                <input type="checkbox" id="showPassword" onchange="togglePassword()">
                <label for="showPassword" style="display: inline; margin: 0;">Show Password</label>
            </div>
            
            <button onclick="analyzePassword()" style="margin-top: 20px;">Analyze Password</button>
        </div>
        
        <div class="results" id="results">
            <h2>Analysis Results</h2>
            
            <div>
                <h3>Password Strength</h3>
                <div class="strength-meter">
                    <div class="strength-bar" id="strengthBar"></div>
                </div>
                <p>Strength: <strong id="strengthText"></strong></p>
                <p>Overall Score: <strong id="scoreText"></strong>/100</p>
            </div>
            
            <div class="crack-time">
                <h3>Estimated Crack Time (GPU)</h3>
                <p id="crackTime"></p>
            </div>
            
            <div class="score-box" id="scoreBox"></div>
            
            <div class="features" id="features"></div>
            
            <div id="vulnerabilities"></div>
            
            <div class="recommendations" id="recommendations"></div>
        </div>
    </div>
    
    <script>
        function togglePassword() {
            const input = document.getElementById('password');
            input.type = document.getElementById('showPassword').checked ? 'text' : 'password';
        }
        
        function analyzePassword() {
            const password = document.getElementById('password').value;
            
            if (!password) {
                alert('Please enter a password');
                return;
            }
            
            fetch('/api/analyze', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ password: password })
            })
            .then(response => response.json())
            .then(data => displayResults(data))
            .catch(error => console.error('Error:', error));
        }
        
        function displayResults(analysis) {
            const results = document.getElementById('results');
            const strength = analysis.strength.toLowerCase().replace(' ', '-');
            
            // Strength bar
            document.getElementById('strengthBar').className = `strength-bar ${strength}`;
            document.getElementById('strengthBar').textContent = analysis.strength;
            document.getElementById('strengthText').textContent = analysis.strength;
            document.getElementById('scoreText').textContent = analysis.overall_score;
            document.getElementById('crackTime').textContent = analysis.crack_time;
            
            // Score boxes
            const scoreBox = document.getElementById('scoreBox');
            scoreBox.innerHTML = `
                <div class="score-item">
                    <h4>Length Score</h4>
                    <div class="score-value">${analysis.scores.length}/25</div>
                </div>
                <div class="score-item">
                    <h4>Character Variety</h4>
                    <div class="score-value">${analysis.scores.character_variety}/25</div>
                </div>
                <div class="score-item">
                    <h4>Pattern Score</h4>
                    <div class="score-value">${analysis.scores.pattern}/25</div>
                </div>
                <div class="score-item">
                    <h4>Entropy Score</h4>
                    <div class="score-value">${analysis.scores.entropy}/25</div>
                </div>
            `;
            
            // Features
            const features = document.getElementById('features');
            features.innerHTML = `
                <h3>Character Features</h3>
                <div class="feature-item ${analysis.features.has_uppercase ? 'feature-yes' : 'feature-no'}">
                    Uppercase Letters: ${analysis.features.has_uppercase ? 'Yes' : 'No'}
                </div>
                <div class="feature-item ${analysis.features.has_lowercase ? 'feature-yes' : 'feature-no'}">
                    Lowercase Letters: ${analysis.features.has_lowercase ? 'Yes' : 'No'}
                </div>
                <div class="feature-item ${analysis.features.has_digits ? 'feature-yes' : 'feature-no'}">
                    Digits: ${analysis.features.has_digits ? 'Yes' : 'No'}
                </div>
                <div class="feature-item ${analysis.features.has_special ? 'feature-yes' : 'feature-no'}">
                    Special Characters: ${analysis.features.has_special ? 'Yes' : 'No'}
                </div>
                <div class="feature-item ${!analysis.features.is_common ? 'feature-yes' : 'feature-no'}">
                    Not a Common Password: ${!analysis.features.is_common ? 'Yes' : 'No (RISKY)'}
                </div>
            `;
            
            // Vulnerabilities
            const vulnDiv = document.getElementById('vulnerabilities');
            if (analysis.vulnerabilities.length > 0) {
                vulnDiv.innerHTML = `
                    <div class="vulnerabilities">
                        <h3>Vulnerabilities Found (${analysis.vulnerabilities.length})</h3>
                        ${analysis.vulnerabilities.map(v => `<div class="vuln-item">${v}</div>`).join('')}
                    </div>
                `;
            } else {
                vulnDiv.innerHTML = '<div class="features" style="background: #e8f5e9;"><h3 style="color: #2e7d32;">No Vulnerabilities Found</h3></div>';
            }
            
            // Recommendations
            const recs = document.getElementById('recommendations');
            const recommendations = [];
            if (!analysis.features.has_uppercase) recommendations.push('Add uppercase letters (A-Z)');
            if (!analysis.features.has_special) recommendations.push('Add special characters (!@#$%^&*)');
            if (analysis.length < 12) recommendations.push('Increase password length to at least 12 characters');
            if (analysis.features.is_common) recommendations.push('Avoid common passwords from known breach lists');
            if (recommendations.length === 0) recommendations.push('Password is secure, no changes recommended');
            
            recs.innerHTML = `
                <h3>Recommendations</h3>
                ${recommendations.map(r => `<div class="rec-item">${r}</div>`).join('')}
            `;
            
            results.classList.add('show');
        }
    </script>
</body>
</html>
"""

@app.route('/')
def dashboard():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.json
    password = data.get('password', '')
    
    if not password:
        return jsonify({'error': 'No password provided'}), 400
    
    analysis = analyzer.analyze(password)
    return jsonify(analysis)

def main():
    print("=" * 60)
    print("Password Strength Analyzer - Web Dashboard")
    print("=" * 60)
    print("Starting server on http://127.0.0.1:5000")
    print("Press Ctrl+C to stop")
    print("=" * 60)
    app.run(debug=True, host='127.0.0.1', port=5000)

if __name__ == '__main__':
    main()
