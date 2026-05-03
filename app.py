from flask import Flask, render_template, request, redirect, url_for, session
from packet_engine import start_sniffing
from detection_engine import alerts, get_stats, stats_history

import threading

app = Flask(__name__)
app.secret_key = "supersecretkey"

# Background sniffing
threading.Thread(target=start_sniffing, daemon=True).start()


# 🔐 LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username == "admin" and password == "admin123":
            session["user"] = username
            return redirect(url_for("dashboard"))
        else:
            return "Invalid Credentials"

    return render_template("login.html")


# 🚪 LOGOUT
@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


# 📊 DASHBOARD
@app.route("/")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    stats = get_stats()

    chart_labels = list(range(len(stats_history)))
    chart_data = stats_history

    return render_template(
        "dashboard.html",
        alerts=alerts,
        stats=stats,
        chart_labels=chart_labels,
        chart_data=chart_data
    )


if __name__ == "__main__":
    app.run(debug=True)