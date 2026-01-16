#!/usr/bin/env python3
"""
Password Strength Analyzer - Analyze password security and strength
Author: Security Researcher
Purpose: Educational tool for understanding password security
"""

import re
import hashlib
import time
from datetime import datetime
from collections import defaultdict


class PasswordStrengthAnalyzer:
    """Analyze password strength with detailed scoring"""
    
    # Common weak passwords
    COMMON_PASSWORDS = {
        '123456', 'password', '12345678', 'qwerty', '123456789',
        'letmein', 'welcome', 'monkey', '1q2w3e4r', 'abc123',
        'password123', '111111', '1234567', 'dragon', 'admin',
        'princess', 'qwertyuiop', 'solo', 'login', 'admin123',
        'starwars', 'football', 'shadow', 'michael', 'batman',
        'sunshine', 'iloveyou', 'trustno1', 'passw0rd', 'master'
    }
    
    # Character set requirements
    UPPERCASE = set('ABCDEFGHIJKLMNOPQRSTUVWXYZ')
    LOWERCASE = set('abcdefghijklmnopqrstuvwxyz')
    DIGITS = set('0123456789')
    SPECIAL = set('!@#$%^&*()_+-=[]{}|;:,.<>?/~`')
    
    def __init__(self):
        self.results = []
        
    def analyze(self, password):
        """Analyze a password and return detailed report"""
        
        analysis = {
            'password': password,
            'length': len(password),
            'timestamp': datetime.now().isoformat(),
            'scores': {},
            'features': {},
            'vulnerabilities': [],
            'strength': 'Unknown',
            'crack_time': 'Unknown',
            'overall_score': 0
        }
        
        # Score components (each out of 25)
        analysis['scores']['length'] = self._score_length(password)
        analysis['scores']['character_variety'] = self._score_character_variety(password)
        analysis['scores']['pattern'] = self._score_pattern(password)
        analysis['scores']['entropy'] = self._score_entropy(password)
        
        # Analyze features
        analysis['features']['has_uppercase'] = any(c in self.UPPERCASE for c in password)
        analysis['features']['has_lowercase'] = any(c in self.LOWERCASE for c in password)
        analysis['features']['has_digits'] = any(c in self.DIGITS for c in password)
        analysis['features']['has_special'] = any(c in self.SPECIAL for c in password)
        analysis['features']['has_sequential'] = self._has_sequential(password)
        analysis['features']['has_repeated'] = self._has_repeated_chars(password)
        analysis['features']['is_common'] = password.lower() in self.COMMON_PASSWORDS
        
        # Check vulnerabilities
        if analysis['features']['is_common']:
            analysis['vulnerabilities'].append('Common password')
        if analysis['features']['has_sequential']:
            analysis['vulnerabilities'].append('Contains sequential characters')
        if analysis['features']['has_repeated']:
            analysis['vulnerabilities'].append('Contains repeated characters')
        if not analysis['features']['has_special']:
            analysis['vulnerabilities'].append('Missing special characters')
        if not analysis['features']['has_uppercase']:
            analysis['vulnerabilities'].append('Missing uppercase letters')
        if not analysis['features']['has_digits']:
            analysis['vulnerabilities'].append('Missing digits')
        if analysis['scores']['length'] < 10:
            analysis['vulnerabilities'].append('Too short (min 12 chars recommended)')
        
        # Calculate overall score
        analysis['overall_score'] = sum(analysis['scores'].values())
        
        # Determine strength
        analysis['strength'] = self._determine_strength(analysis['overall_score'], 
                                                        len(analysis['vulnerabilities']))
        
        # Estimate crack time
        analysis['crack_time'] = self._estimate_crack_time(password)
        
        self.results.append(analysis)
        return analysis
    
    def _score_length(self, password):
        """Score based on length (0-25)"""
        length = len(password)
        if length < 6:
            return 0
        elif length < 8:
            return 5
        elif length < 10:
            return 10
        elif length < 12:
            return 15
        elif length < 16:
            return 20
        else:
            return 25
    
    def _score_character_variety(self, password):
        """Score based on character variety (0-25)"""
        variety = 0
        if any(c in self.UPPERCASE for c in password):
            variety += 1
        if any(c in self.LOWERCASE for c in password):
            variety += 1
        if any(c in self.DIGITS for c in password):
            variety += 1
        if any(c in self.SPECIAL for c in password):
            variety += 1
        
        # Convert to 0-25 score
        return variety * 6 + 1
    
    def _score_pattern(self, password):
        """Score based on predictable patterns (0-25)"""
        score = 25
        
        # Deduct for sequential characters
        if self._has_sequential(password):
            score -= 5
        
        # Deduct for repeated characters
        if self._has_repeated_chars(password):
            score -= 5
        
        # Deduct for common words
        if any(word in password.lower() for word in ['password', 'admin', 'user', 'test']):
            score -= 5
        
        return max(0, score)
    
    def _score_entropy(self, password):
        """Score based on entropy calculation (0-25)"""
        unique_chars = len(set(password))
        charset_size = 0
        
        if any(c in self.UPPERCASE for c in password):
            charset_size += 26
        if any(c in self.LOWERCASE for c in password):
            charset_size += 26
        if any(c in self.DIGITS for c in password):
            charset_size += 10
        if any(c in self.SPECIAL for c in password):
            charset_size += len(self.SPECIAL)
        
        if charset_size == 0:
            return 0
        
        # Simplified entropy calculation
        import math
        entropy = len(password) * math.log2(charset_size)
        
        # Convert to 0-25 scale
        if entropy < 30:
            return 0
        elif entropy < 50:
            return 5
        elif entropy < 70:
            return 10
        elif entropy < 90:
            return 15
        elif entropy < 120:
            return 20
        else:
            return 25
    
    def _has_sequential(self, password):
        """Check for sequential characters"""
        for i in range(len(password) - 1):
            if ord(password[i]) + 1 == ord(password[i + 1]):
                return True
        return False
    
    def _has_repeated_chars(self, password):
        """Check for repeated characters"""
        for i in range(len(password) - 1):
            if password[i] == password[i + 1]:
                return True
        return False
    
    def _determine_strength(self, score, vulnerabilities):
        """Determine strength level"""
        if score < 25:
            return 'Very Weak'
        elif score < 40:
            return 'Weak'
        elif score < 60:
            return 'Fair'
        elif score < 80:
            return 'Strong'
        else:
            if vulnerabilities > 0:
                return 'Very Strong'
            else:
                return 'Excellent'
    
    def _estimate_crack_time(self, password):
        """Estimate time to crack with GPU"""
        import math
        
        charset_size = 0
        if any(c in self.UPPERCASE for c in password):
            charset_size += 26
        if any(c in self.LOWERCASE for c in password):
            charset_size += 26
        if any(c in self.DIGITS for c in password):
            charset_size += 10
        if any(c in self.SPECIAL for c in password):
            charset_size += len(self.SPECIAL)
        
        if charset_size == 0:
            return 'Instant'
        
        # Calculate possible combinations
        combinations = charset_size ** len(password)
        
        # Assume 1 billion guesses per second (GPU)
        guesses_per_second = 1e9
        avg_time_seconds = combinations / (2 * guesses_per_second)
        
        # Convert to human readable
        if avg_time_seconds < 1:
            return 'Less than 1 second'
        elif avg_time_seconds < 60:
            return f'{int(avg_time_seconds)} seconds'
        elif avg_time_seconds < 3600:
            minutes = avg_time_seconds / 60
            return f'{int(minutes)} minutes'
        elif avg_time_seconds < 86400:
            hours = avg_time_seconds / 3600
            return f'{int(hours)} hours'
        elif avg_time_seconds < 31536000:
            days = avg_time_seconds / 86400
            if days < 30:
                return f'{int(days)} days'
            else:
                months = days / 30
                return f'{int(months)} months'
        else:
            years = avg_time_seconds / 31536000
            if years < 1000:
                return f'{int(years)} years'
            else:
                return 'Centuries'
    
    def get_report(self, analysis):
        """Generate human-readable report"""
        report = f"""
PASSWORD STRENGTH ANALYSIS REPORT
{'=' * 60}

Password Analysis: {'*' * len(analysis['password'])}
Length: {analysis['length']} characters
Strength: {analysis['strength']}
Overall Score: {analysis['overall_score']}/100

SCORES BY COMPONENT
{'-' * 60}
Length Score: {analysis['scores']['length']}/25
Character Variety: {analysis['scores']['character_variety']}/25
Pattern Score: {analysis['scores']['pattern']}/25
Entropy Score: {analysis['scores']['entropy']}/25

CHARACTER FEATURES
{'-' * 60}
Uppercase Letters: {'Yes' if analysis['features']['has_uppercase'] else 'No'}
Lowercase Letters: {'Yes' if analysis['features']['has_lowercase'] else 'No'}
Digits: {'Yes' if analysis['features']['has_digits'] else 'No'}
Special Characters: {'Yes' if analysis['features']['has_special'] else 'No'}

SECURITY ANALYSIS
{'-' * 60}
Is Common Password: {'Yes (RISKY)' if analysis['features']['is_common'] else 'No (Good)'}
Sequential Characters: {'Yes (WEAK)' if analysis['features']['has_sequential'] else 'No (Good)'}
Repeated Characters: {'Yes (WEAK)' if analysis['features']['has_repeated'] else 'No (Good)'}

VULNERABILITIES FOUND: {len(analysis['vulnerabilities'])}
{'-' * 60}
"""
        if analysis['vulnerabilities']:
            for vuln in analysis['vulnerabilities']:
                report += f"- {vuln}\n"
        else:
            report += "No vulnerabilities detected\n"
        
        report += f"""
CRACK TIME ESTIMATION
{'-' * 60}
Estimated Time to Crack (GPU): {analysis['crack_time']}

RECOMMENDATIONS
{'-' * 60}
"""
        if analysis['strength'] in ['Very Weak', 'Weak']:
            report += "- Change this password immediately\n"
        
        recommendations = []
        if not analysis['features']['has_uppercase']:
            recommendations.append("- Add uppercase letters (A-Z)")
        if not analysis['features']['has_special']:
            recommendations.append("- Add special characters (!@#$%^&*)")
        if analysis['length'] < 12:
            recommendations.append("- Increase password length to at least 12 characters")
        if analysis['features']['is_common']:
            recommendations.append("- Avoid common passwords from known breach lists")
        if not recommendations:
            recommendations.append("- Password is secure, no changes recommended")
        
        for rec in recommendations:
            report += rec + "\n"
        
        report += f"""
{'=' * 60}
Report Generated: {analysis['timestamp']}
"""
        return report


class DictionaryAttack:
    """Simulate dictionary attack on password hashes"""
    
    def __init__(self, wordlist_file=None):
        self.wordlist = self._load_wordlist(wordlist_file)
        self.attempts = 0
        self.found = False
        
    def _load_wordlist(self, filename):
        """Load wordlist from file or use common passwords"""
        if filename:
            try:
                with open(filename, 'r') as f:
                    return [word.strip() for word in f.readlines()]
            except FileNotFoundError:
                print(f"Wordlist file {filename} not found")
                return list(PasswordStrengthAnalyzer.COMMON_PASSWORDS)
        else:
            # Use common passwords as default
            return list(PasswordStrengthAnalyzer.COMMON_PASSWORDS)
    
    def hash_password(self, password, algorithm='md5'):
        """Hash a password"""
        if algorithm == 'md5':
            return hashlib.md5(password.encode()).hexdigest()
        elif algorithm == 'sha1':
            return hashlib.sha1(password.encode()).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(password.encode()).hexdigest()
        else:
            return hashlib.md5(password.encode()).hexdigest()
    
    def crack(self, target_hash, algorithm='md5', max_attempts=None):
        """Attempt to crack a hash using dictionary attack"""
        start_time = time.time()
        self.attempts = 0
        self.found = False
        found_password = None
        
        for word in self.wordlist:
            self.attempts += 1
            
            if max_attempts and self.attempts > max_attempts:
                break
            
            word_hash = self.hash_password(word, algorithm)
            
            if word_hash == target_hash:
                self.found = True
                found_password = word
                break
        
        elapsed_time = time.time() - start_time
        
        return {
            'found': self.found,
            'password': found_password,
            'attempts': self.attempts,
            'time_seconds': elapsed_time,
            'algorithm': algorithm
        }


def main():
    """Example usage"""
    analyzer = PasswordStrengthAnalyzer()
    
    # Test passwords
    test_passwords = [
        'password',
        '12345678',
        'MyPassword123!',
        'P@ssw0rd!Secure#2024',
        'abc123def456',
        'SuperSecure@123!'
    ]
    
    print("PASSWORD STRENGTH ANALYZER")
    print("=" * 60)
    
    for pwd in test_passwords:
        analysis = analyzer.analyze(pwd)
        print(analyzer.get_report(analysis))
        print("\n")


if __name__ == '__main__':
    main()
