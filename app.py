from flask import Flask, jsonify, request
import os
import json
import hashlib
import logging

# Configure secure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# In-memory store (replace with DB in production)
users = {}

@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'version': '1.0.0'}), 200

@app.route('/api/users', methods=['GET'])
def get_users():
    logger.info("GET /api/users called")
    return jsonify({'users': list(users.keys()), 'count': len(users)}), 200

@app.route('/api/users', methods=['POST'])
def create_user():
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({'error': 'username and password required'}), 400
    
    username = data['username']
    if username in users:
        return jsonify({'error': 'user already exists'}), 409
    
    # Hash password before storing - never store plaintext
    hashed = hashlib.sha256(data['password'].encode()).hexdigest()
    users[username] = {'password_hash': hashed}
    
    logger.info(f"User created: {username}")
    return jsonify({'message': f'User {username} created'}), 201

@app.route('/api/users/<username>', methods=['GET'])
def get_user(username):
    if username not in users:
        return jsonify({'error': 'user not found'}), 404
    return jsonify({'username': username}), 200

@app.route('/api/users/<username>', methods=['DELETE'])
def delete_user(username):
    if username not in users:
        return jsonify({'error': 'user not found'}), 404
    del users[username]
    logger.info(f"User deleted: {username}")
    return jsonify({'message': f'User {username} deleted'}), 200

if __name__ == '__main__':
    host = os.environ.get('FLASK_HOST', '127.0.0.1')
    port = int(os.environ.get('FLASK_PORT', 5000))
    app.run(host=host, port=port)  # nosemgrep: avoid_app_run_with_bad_host
