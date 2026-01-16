#!/bin/bash
# Password Analyzer Setup Script

echo "=========================================="
echo "Password Strength Analyzer - Setup"
echo "=========================================="
echo ""

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "Python 3 not found. Please install Python 3.8+"
    exit 1
fi

PYTHON_VERSION=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
echo "Python $PYTHON_VERSION found"
echo ""

# Create virtual environment
echo "Creating virtual environment..."
python3 -m venv venv
source venv/bin/activate
echo "Virtual environment created"
echo ""

# Upgrade pip
echo "Upgrading pip..."
pip install --upgrade pip > /dev/null 2>&1
echo ""

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt
if [ $? -ne 0 ]; then
    echo "Failed to install dependencies"
    exit 1
fi
echo "Dependencies installed"
echo ""

# Set permissions
chmod +x password_analyzer.py
chmod +x password_dashboard.py

echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "1. Activate venv: source venv/bin/activate"
echo "2. Run analyzer: python3 password_analyzer.py"
echo "3. Run dashboard: python3 password_dashboard.py"
echo "4. Visit: http://127.0.0.1:5000"
echo ""
echo "=========================================="
