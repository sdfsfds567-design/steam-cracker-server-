from flask import Flask, request, jsonify, render_template_string
import sqlite3
import hashlib
import jwt
import datetime
import os
from functools import wraps

app = Flask(__name__)
app.secret_key = 'toprak_steam_cracker_2024_secret_key'

# Veritabanı başlatma
def init_db():
    conn = sqlite3.connect('license_database.db')
    cursor = conn.cursor()
    
    # Kullanıcılar tablosu
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            hwid TEXT UNIQUE NOT NULL,
            is_active BOOLEAN DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            last_check TIMESTAMP,
            ip_address TEXT,
            version TEXT
        )
    ''')
    
    # Admin kullanıcı oluştur
    admin_pass = hashlib.sha256('toprak123'.encode()).hexdigest()
    cursor.execute('INSERT OR IGNORE INTO users (username, password_hash, hwid, is_active) VALUES (?, ?, ?, ?)',
                   ('admin', admin_pass, 'admin_hwid', 1))
    
    conn.commit()
    conn.close()

# Admin kontrolü decorator
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth = request.authorization
        if not auth or auth.username != 'admin' or hashlib.sha256(auth.password.encode()).hexdigest() != hashlib.sha256('toprak123'.encode()).hexdigest():
            return jsonify({'error': 'Admin yetkisi gerekli'}), 401
        return f(*args, **kwargs)
    return decorated_function

# Ana sayfa
@app.route('/')
def home():
    return jsonify({
        'status': 'active',
        'message': 'Toprak Steam Cracker License Server',
        'version': '1.0'
    })

# Login endpoint
@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        username = data.get('username')
        password_hash = data.get('password')
        hwid = data.get('hwid')
        version = data.get('version', '4.1')
        
        conn = sqlite3.connect('license_database.db')
        cursor = conn.cursor()
        
        # Kullanıcı kontrolü
        cursor.execute('SELECT * FROM users WHERE username = ? AND password_hash = ?', 
                      (username, password_hash))
        user = cursor.fetchone()
        
        if not user:
            conn.close()
            return jsonify({'success': False, 'message': 'Kullanıcı adı veya şifre hatalı!'})
        
        # HWID kontrolü
        if user[3] != hwid and user[3] != 'admin_hwid':  # hwid sütunu
            conn.close()
            return jsonify({'success': False, 'message': 'Bu cihaz için yetkiniz yok!'})
        
        # Aktif mi kontrolü
        if not user[4]:  # is_active sütunu
            conn.close()
            return jsonify({'success': False, 'message': 'Hesabınız devre dışı bırakılmış!'})
        
        # Giriş bilgilerini güncelle
        cursor.execute('UPDATE users SET last_login = ?, ip_address = ?, version = ? WHERE username = ?',
                      (datetime.datetime.now().isoformat(), request.remote_addr, version, username))
        conn.commit()
        
        # Token oluştur
        token = jwt.encode({
            'username': username,
            'hwid': hwid,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
        }, app.secret_key, algorithm='HS256')
        
        conn.close()
        return jsonify({
            'success': True, 
            'message': 'Giriş başarılı!',
            'token': token
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Sunucu hatası: {str(e)}'})

# Lisans kontrolü
@app.route('/api/check_license', methods=['POST'])
def check_license():
    try:
        data = request.get_json()
        token = data.get('token')
        hwid = data.get('hwid')
        
        # Token doğrula
        try:
            payload = jwt.decode(token, app.secret_key, algorithms=['HS256'])
        except jwt.ExpiredSignatureError:
            return jsonify({'active': False, 'message': 'Token süresi dolmuş'})
        except jwt.InvalidTokenError:
            return jsonify({'active': False, 'message': 'Geçersiz token'})
        
        username = payload['username']
        
        conn = sqlite3.connect('license_database.db')
        cursor = conn.cursor()
        
        # Kullanıcı durumunu kontrol et
        cursor.execute('SELECT is_active FROM users WHERE username = ? AND hwid = ?', 
                      (username, hwid))
        result = cursor.fetchone()
        
        if not result:
            conn.close()
            return jsonify({'active': False, 'message': 'Kullanıcı bulunamadı'})
        
        # Son kontrol zamanını güncelle
        cursor.execute('UPDATE users SET last_check = ? WHERE username = ?',
                      (datetime.datetime.now().isoformat(), username))
        conn.commit()
        conn.close()
        
        return jsonify({
            'active': bool(result[0]),
            'message': 'Aktif' if result[0] else 'Devre dışı'
        })
        
    except Exception as e:
        return jsonify({'active': False, 'message': f'Hata: {str(e)}'})

# Admin Panel HTML
ADMIN_PANEL_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Steam Cracker Admin Panel</title>
    <meta charset="utf-8">
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #1a1a1a; color: white; }
        .container { max-width: 1200px; margin: 0 auto; }
        .header { text-align: center; margin-bottom: 30px; }
        .stats { display: flex; gap: 20px; margin-bottom: 30px; }
        .stat-box { flex: 1; padding: 20px; background: #2d2d2d; border-radius: 8px; text-align: center; }
        .stat-number { font-size: 2em; font-weight: bold; color: #00ff88; }
        .controls { margin-bottom: 30px; }
        .btn { padding: 10px 20px; margin: 5px; border: none; border-radius: 5px; cursor: pointer; font-size: 14px; }
        .btn-danger { background: #ff4757; color: white; }
        .btn-success { background: #00ff88; color: black; }
        .btn-warning { background: #ffa502; color: black; }
        .users-table { width: 100%; border-collapse: collapse; background: #2d2d2d; border-radius: 8px; overflow: hidden; }
        .users-table th, .users-table td { padding: 12px; text-align: left; border-bottom: 1px solid #444; }
        .users-table th { background: #333; }
        .status-active { color: #00ff88; }
        .status-inactive { color: #ff4757; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🎛️ STEAM CRACKER KONTROL PANELİ</h1>
            <p>Tüm kullanıcıları buradan kontrol edebilirsiniz</p>
        </div>
        
        <div class="stats">
            <div class="stat-box">
                <div class="stat-number" id="total-users">-</div>
                <div>Toplam Kullanıcı</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" id="active-users">-</div>
                <div>Aktif Kullanıcı</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" id="online-users">-</div>
                <div>Online Kullanıcı</div>
            </div>
        </div>
        
        <div class="controls">
            <button class="btn btn-danger" onclick="disableAllUsers()">🔴 TÜM KULLANICILARI ENGELLE</button>
            <button class="btn btn-success" onclick="enableAllUsers()">✅ TÜM KULLANICILARI AKTİF ET</button>
            <button class="btn btn-warning" onclick="refreshData()">🔄 YENİLE</button>
        </div>
        
        <table class="users-table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Kullanıcı Adı</th>
                    <th>HWID</th>
                    <th>Durum</th>
                    <th>Son Giriş</th>
                    <th>Son Kontrol</th>
                    <th>IP Adres</th>
                    <th>Sürüm</th>
                    <th>İşlemler</th>
                </tr>
            </thead>
            <tbody id="users-table-body">
                <!-- Kullanıcı verileri buraya yüklenecek -->
            </tbody>
        </table>
    </div>
    
    <script>
        function refreshData() {
            fetch('/admin/api/users')
                .then(response => response.json())
                .then(data => {
                    updateStats(data.stats);
                    updateUsersTable(data.users);
                });
        }
        
        function updateStats(stats) {
            document.getElementById('total-users').textContent = stats.total;
            document.getElementById('active-users').textContent = stats.active;
            document.getElementById('online-users').textContent = stats.online;
        }
        
        function updateUsersTable(users) {
            const tbody = document.getElementById('users-table-body');
            tbody.innerHTML = '';
            
            users.forEach(user => {
                const row = document.createElement('tr');
                const statusClass = user.is_active ? 'status-active' : 'status-inactive';
                const statusText = user.is_active ? 'Aktif' : 'Devre Dışı';
                
                row.innerHTML = `
                    <td>${user.id}</td>
                    <td>${user.username}</td>
                    <td>${user.hwid.substring(0, 8)}...</td>
                    <td class="${statusClass}">${statusText}</td>
                    <td>${user.last_login || 'Hiç'}</td>
                    <td>${user.last_check || 'Hiç'}</td>
                    <td>${user.ip_address || '-'}</td>
                    <td>${user.version || '-'}</td>
                    <td>
                        <button class="btn ${user.is_active ? 'btn-danger' : 'btn-success'}" 
                                onclick="toggleUser(${user.id}, ${!user.is_active})">
                            ${user.is_active ? 'Engelle' : 'Aktif Et'}
                        </button>
                    </td>
                `;
                tbody.appendChild(row);
            });
        }
        
        function toggleUser(userId, newStatus) {
            fetch('/admin/api/toggle_user', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({user_id: userId, active: newStatus})
            })
            .then(() => refreshData());
        }
        
        function disableAllUsers() {
            if (confirm('TÜM kullanıcıları engellemek istediğinizden emin misiniz?')) {
                fetch('/admin/api/disable_all', {method: 'POST'})
                .then(() => {
                    alert('Tüm kullanıcılar engellendi!');
                    refreshData();
                });
            }
        }
        
        function enableAllUsers() {
            fetch('/admin/api/enable_all', {method: 'POST'})
            .then(() => {
                alert('Tüm kullanıcılar aktif edildi!');
                refreshData();
            });
        }
        
        // Sayfa yüklendiğinde verileri getir
        refreshData();
        
        // Her 30 saniyede bir otomatik yenile
        setInterval(refreshData, 30000);
    </script>
</body>
</html>
'''

# Admin Panel
@app.route('/admin')
@admin_required
def admin_panel():
    return ADMIN_PANEL_HTML

# Admin API - Kullanıcı listesi
@app.route('/admin/api/users')
@admin_required
def admin_users():
    conn = sqlite3.connect('license_database.db')
    cursor = conn.cursor()
    
    # Kullanıcı listesi
    cursor.execute('SELECT * FROM users WHERE username != "admin"')
    users = []
    for row in cursor.fetchall():
        users.append({
            'id': row[0],
            'username': row[1],
            'hwid': row[3],
            'is_active': bool(row[4]),
            'created_at': row[5],
            'last_login': row[6],
            'last_check': row[7],
            'ip_address': row[8],
            'version': row[9]
        })
    
    # İstatistikler
    cursor.execute('SELECT COUNT(*) FROM users WHERE username != "admin"')
    total_users = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM users WHERE is_active = 1 AND username != "admin"')
    active_users = cursor.fetchone()[0]
    
    # Son 5 dakikada kontrol eden kullanıcılar (online)
    five_minutes_ago = (datetime.datetime.now() - datetime.timedelta(minutes=5)).isoformat()
    cursor.execute('SELECT COUNT(*) FROM users WHERE last_check > ? AND username != "admin"', (five_minutes_ago,))
    online_users = cursor.fetchone()[0]
    
    conn.close()
    
    return jsonify({
        'users': users,
        'stats': {
            'total': total_users,
            'active': active_users,
            'online': online_users
        }
    })

# Admin API - Kullanıcı durumu değiştir
@app.route('/admin/api/toggle_user', methods=['POST'])
@admin_required
def toggle_user():
    data = request.get_json()
    user_id = data.get('user_id')
    active = data.get('active')
    
    conn = sqlite3.connect('license_database.db')
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET is_active = ? WHERE id = ?', (active, user_id))
    conn.commit()
    conn.close()
    
    return jsonify({'success': True})

# Admin API - Tüm kullanıcıları engelle
@app.route('/admin/api/disable_all', methods=['POST'])
@admin_required
def disable_all_users():
    conn = sqlite3.connect('license_database.db')
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET is_active = 0 WHERE username != "admin"')
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Tüm kullanıcılar engellendi'})

# Admin API - Tüm kullanıcıları aktif et
@app.route('/admin/api/enable_all', methods=['POST'])
@admin_required
def enable_all_users():
    conn = sqlite3.connect('license_database.db')
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET is_active = 1 WHERE username != "admin"')
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Tüm kullanıcılar aktif edildi'})

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)
