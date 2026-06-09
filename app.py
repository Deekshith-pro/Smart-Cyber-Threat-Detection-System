import streamlit as st
import sqlite3
import hashlib
import pandas as pd

try:
    from threat_detector import detect_threat
except ImportError:
    def detect_threat(username):
        return "Unknown"

conn = sqlite3.connect(
    "security.db",
    check_same_thread=False
)

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    status TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
)
""")

conn.commit()

def hash_password(password):
    return hashlib.sha256(
        password.encode()
    ).hexdigest()

st.set_page_config(
    page_title="Smart Cyber Threat Detection",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Smart Cyber Threat Detection System")

menu = st.sidebar.selectbox(
    "Menu",
    [
        "Register",
        "Login",
        "Dashboard"
    ]
)

# REGISTER

if menu == "Register":

    st.subheader("User Registration")

    username = st.text_input("Username")

    password = st.text_input(
        "Password",
        type="password"
    )

    if st.button("Register"):

        try:

            cursor.execute(
                """
                INSERT INTO users(username,password)
                VALUES(?,?)
                """,
                (
                    username,
                    hash_password(password)
                )
            )

            conn.commit()

            st.success(
                "Registration Successful"
            )

        except:
            st.error(
                "Username Already Exists"
            )

# LOGIN

elif menu == "Login":

    st.subheader("User Login")

    username = st.text_input("Username")

    password = st.text_input(
        "Password",
        type="password"
    )

    if st.button("Login"):

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE username=?
            AND password=?
            """,
            (
                username,
                hash_password(password)
            )
        )

        user = cursor.fetchone()

        if user:

            cursor.execute(
                """
                INSERT INTO logs(username,status)
                VALUES(?,?)
                """,
                (username, "SUCCESS")
            )

            conn.commit()

            st.success(
                "Login Successful"
            )

        else:

            cursor.execute(
                """
                INSERT INTO logs(username,status)
                VALUES(?,?)
                """,
                (username, "FAILED")
            )

            conn.commit()

            threat = detect_threat(
                username
            )

            st.error(
                "Invalid Credentials"
            )

            st.warning(
                f"Threat Level: {threat}"
            )

# DASHBOARD

elif menu == "Dashboard":

    st.subheader("Security Dashboard")

    cursor.execute(
        "SELECT * FROM logs"
    )

    logs = cursor.fetchall()

    if logs:

        df = pd.DataFrame(
            logs,
            columns=[
                "ID",
                "Username",
                "Status",
                "Timestamp"
            ]
        )

        st.dataframe(
            df,
            use_container_width=True
        )

        total_attempts = len(df)

        failed_attempts = len(
            df[df["Status"] == "FAILED"]
        )

        success_attempts = len(
            df[df["Status"] == "SUCCESS"]
        )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Total Attempts",
            total_attempts
        )

        col2.metric(
            "Successful",
            success_attempts
        )

        col3.metric(
            "Failed",
            failed_attempts
        )

    else:

        st.info(
            "No Login Activity Found"
        )