"""
Sample vulnerable code for testing.
"""

# SQL Injection vulnerability
def vulnerable_sql_query(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return query


# XSS vulnerability
def vulnerable_xss(user_input):
    html = f"<div>{user_input}</div>"
    return html


# Command Injection vulnerability
def vulnerable_command(filename):
    import os
    os.system(f"cat {filename}")


# Hard-coded credentials
API_KEY = "sk-1234567890abcdef"
PASSWORD = "admin123"


# Buffer overflow risk
def vulnerable_buffer(data):
    buffer = [0] * 10
    for i in range(len(data)):
        buffer[i] = data[i]  # No bounds checking
    return buffer


# Path traversal
def vulnerable_file_access(filename):
    with open(f"/data/{filename}", 'r') as f:
        return f.read()

