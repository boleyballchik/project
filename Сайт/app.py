import sqlite3
import json
import requests
import dns.resolver
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for
import time

app = Flask(__name__)

def check_ssl(domain):
    api_url = f"https://api.ssllabs.com/api/v3/analyze?host={domain}&fromCache=on"
    try:
        for _ in range(3):
            response = requests.get(api_url, timeout=10)
            if response.status_code != 200:
                return {'status': 'failed', 'details': 'Сервис SSL Labs временно недоступен'}

            data = response.json()
            if data.get('status') == 'READY':
                endpoints = data.get('endpoints', [{}])[0]
                grade = endpoints.get('grade', 'N/A')
                status = 'passed' if grade in ['A', 'A+'] else 'warning' if grade in ['B', 'C'] else 'failed'
                details = f"SSL Оценка: {grade}. Проверка завершена."
                return {'status': status, 'details': details}

            time.sleep(5)
        return {'status': 'warning', 'details': 'Проверка SSL занимает время, обновите страницу позже.'}
    except Exception as e:
        return {'status': 'failed', 'details': f'Ошибка API: {str(e)}'}


def init_db():
    conn = sqlite3.connect('reports.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            date DATETIME NOT NULL,
            report_json TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


def save_report(domain, report_data):
    conn = sqlite3.connect('reports.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO reports (domain, date, report_json)
        VALUES (?, ?, ?)
    ''', (domain, datetime.now(), json.dumps(report_data)))
    report_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return report_id


def get_report(report_id):
    conn = sqlite3.connect('reports.db')
    cursor = conn.cursor()
    cursor.execute('SELECT report_json FROM reports WHERE id = ?', (report_id,))
    result = cursor.fetchone()
    conn.close()
    return json.loads(result[0]) if result else None


def check_headers(domain):
    try:
        r = requests.get(f"https://{domain}", timeout=5)
        h = r.headers
        passed = 'Strict-Transport-Security' in h
        return {
            'status': 'passed' if passed else 'warning',
            'details': f"Сервер: {h.get('Server', 'Скрыт')}. HSTS: {'Есть' if passed else 'Нет'}"
        }
    except:
        return {'status': 'failed', 'details': 'Ошибка HTTPS соединения'}


def check_dns(domain):
    try:
        dns.resolver.resolve(domain, 'A')
        return {'status': 'passed', 'details': 'DNS записи найдены'}
    except:
        return {'status': 'failed', 'details': 'Ошибка DNS: домен не найден'}


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    domain = request.form.get('domain')
    if not domain:
        return "Укажите домен", 400

    h_res = check_headers(domain)
    d_res = check_dns(domain)
    s_res = check_ssl(domain)

    results_list = [h_res, d_res, s_res]
    passed_count = sum(1 for x in results_list if x['status'] == 'passed')

    if passed_count == 3:
        score = 100
    elif passed_count == 2:
        score = 66
    elif passed_count == 1:
        score = 33
    else:
        score = 0

    report_data = {
        'domain': domain,
        'score': score,
        'checks': {
            'HEADERS': h_res,
            'DNS': d_res,
            'SSL/TLS': s_res
        }
    }

    report_id = save_report(domain, report_data)
    return redirect(url_for('show_report', report_id=report_id))


@app.route('/report/<int:report_id>')
def show_report(report_id):
    report_data = get_report(report_id)
    if not report_data:
        return "Отчет не найден", 404
    return render_template('report.html', report=report_data, domain=report_data.get('domain', 'Неизвестно'))


@app.route('/history')
def history():
    conn = sqlite3.connect('reports.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id, domain, date FROM reports ORDER BY date DESC')
    rows = cursor.fetchall()
    conn.close()

    html = "<h1>История проверок</h1><ul>"
    for row in rows:
        html += f'<li>{row[2]} - <a href="/report/{row[0]}">{row[1]}</a></li>'
    html += "</ul><br><a href='/'>На главную</a>"

    return html

if __name__ == '__main__':
    init_db()
    app.run(debug=True)