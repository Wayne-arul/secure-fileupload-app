from flask import Flask, request, render_template, redirect, url_for, flash, send_file
from flask_sqlalchemy import SQLAlchemy
import os
import uuid
import magic
from datetime import datetime
import re

app = Flask(__name__)
app.config['SECRET_KEY'] = 'password123'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///files.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024  # 1MB max file size

db = SQLAlchemy(app)

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Database model
class FileRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.String(36), unique=True, nullable=False)  # Random UUID
    original_name = db.Column(db.String(100), nullable=False)
    file_path = db.Column(db.String(200), nullable=False)
    upload_time = db.Column(db.DateTime, default=datetime.utcnow)
    file_size = db.Column(db.Integer)
    mime_type = db.Column(db.String(100))

# Security configurations
ALLOWED_EXTENSIONS = {'txt'}
ALLOWED_MIME_TYPES = {'text/plain'} 
BLOCKED_EXTENSIONS = {
    'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'phtml',
    'html', 'htm', 'jsp', 'jspx', 'asp', 'aspx', 'svg', 'xml',
    'exe', 'bat', 'cmd', 'sh', 'bin', 'js', 'vbs'
}

def generate_secure_filename(original_name):
    # here we gen the random uuid
    ext = original_name.rsplit('.', 1)[1].lower() if '.' in original_name else 'txt'
    random_id = str(uuid.uuid4())
    return f"{random_id}.{ext}"

def is_safe_text_file(file_stream):

    try:
        # mime detection
        file_start = file_stream.read(2048)
        file_stream.seek(0)  
        mime = magic.from_buffer(file_start, mime=True)
        
        # mime type checking
        if mime not in ALLOWED_MIME_TYPES:
            return False, f"Invalid file type: {mime}"
        
        if b'\x00' in file_start:
            return False, "File contains null bytes (likely binary)"

        if b'<?php' in file_start.lower():
            return False, "File contains PHP code"

        if b'<script' in file_start.lower():
            return False, "File contains script tags"

        if b'<svg' in file_start.lower():
            return False, "File contains SVG content"
        
        # Checking textencoding
        try:
            file_start.decode('utf-8')
        except UnicodeDecodeError:
            return False, "File is not valid UTF-8 text"
        
        return True, mime
        
    except Exception as e:
        return False, f"File validation error: {str(e)}"

def sanitize_filename(filename):
    filename = os.path.basename(filename)
    filename = filename.replace('\x00', '')
    filename = re.sub(r'[^\w\.-]', '_', filename)
    if len(filename) > 100:
        name, ext = os.path.splitext(filename)
        filename = name[:95] + ext
    return filename


def validate_file_extension(filename):
    if '.' not in filename:
        return False, "No file extension"
    ext = filename.rsplit('.', 1)[1].lower()
    
    # here we check blocked extension
    if ext.lower() in [e.lower() for e in BLOCKED_EXTENSIONS]:
        return False, f"Blocked file extension: {ext}"
    
    # checks  allowed extensions
    if ext not in ALLOWED_EXTENSIONS:
        return False, f"File extension not allowed: {ext}"
    if len(filename.rsplit('.', 2)) > 2:
        return False, "Double extensions not allowed"
    if '%00' in filename:
        return False, "Null byte injection detected"
    
    return True, ext

@app.route('/')
def index():
    files = FileRecord.query.order_by(FileRecord.upload_time.desc()).all()
    return render_template('index.html', files=files)

@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('index'))
    
    file = request.files['file']
    
    if file.filename == '':
        flash('No file selected', 'error')
        return redirect(url_for('index'))
    
    is_valid_ext, ext_msg = validate_file_extension(file.filename)
    if not is_valid_ext:
        flash(ext_msg, 'error')
        return redirect(url_for('index'))
    original_name = sanitize_filename(file.filename)
    is_safe, mime_msg = is_safe_text_file(file.stream)
    if not is_safe:
        flash(mime_msg, 'error')
        return redirect(url_for('index'))
    
    try:
        secure_filename = generate_secure_filename(original_name)
        file_path = os.path.join(UPLOAD_FOLDER, secure_filename)
        file.stream.seek(0)
        file.save(file_path)
        file_size = os.path.getsize(file_path)

        file_record = FileRecord(
            file_id=secure_filename.split('.')[0],
            original_name=original_name,
            file_path=file_path,
            file_size=file_size,
            mime_type=mime_msg
        )
        
        db.session.add(file_record)
        db.session.commit()
        
        flash(f'File "{original_name}" uploaded successfully!', 'success')
        
    except Exception as e:
        flash(f'Error uploading file: {str(e)}', 'error')
    
    return redirect(url_for('index'))

@app.route('/view/<file_id>')
def view_file(file_id):
    """View text file content (read-only)"""
    file_record = FileRecord.query.filter_by(file_id=file_id).first_or_404()
    
    try:
        with open(file_record.file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        return render_template('view_file.html', 
                             file=file_record, 
                             content=content,
                             filename=file_record.original_name)
    
    except Exception as e:
        flash(f'Error reading file: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route('/download/<file_id>')
def download_file(file_id):
    file_record = FileRecord.query.filter_by(file_id=file_id).first_or_404()
    
    return send_file(
        file_record.file_path,
        as_attachment=True,
        download_name=file_record.original_name
    )

@app.route('/delete/<file_id>', methods=['POST'])
def delete_file(file_id):
    """Delete file"""
    file_record = FileRecord.query.filter_by(file_id=file_id).first_or_404()
    
    try:
        # Delete the file from filesystem
        if os.path.exists(file_record.file_path):
            os.remove(file_record.file_path)
        
        # Delete from database
        db.session.delete(file_record)
        db.session.commit()
        flash('File deleted successfully!', 'success')
    except Exception as e:
        flash(f'Error deleting file: {str(e)}', 'error')
    
    return redirect(url_for('index'))

@app.errorhandler(413)
def too_large(e):
    flash('File too large. Maximum size is 1MB.', 'error')
    return redirect(url_for('index'))

# initailly creating database tables
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)