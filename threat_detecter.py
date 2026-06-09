import sqlite3

conn = sqlite3.connect("security.db", check_same_thread=False)
cursor = conn.cursor()

def get_failed_attempts(username):

    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE username=?
        AND status='FAILED'
    """, (username,))

    return cursor.fetchone()[0]

def detect_threat(username):

    attempts = get_failed_attempts(username)

    if attempts >= 5:
        return "HIGH RISK - Possible Brute Force Attack"

    elif attempts >= 3:
        return "MEDIUM RISK - Suspicious Activity"

    else:
        return "LOW RISK"