// app.js
require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const mysql = require('mysql2/promise');
const multer = require('multer');
const path = require('path');
const fs = require('fs');          // Untuk existsSync, mkdirSync
const fsp = require('fs').promises; // Untuk unlink, access (async)

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public'));
app.set('view engine', 'ejs');

// Session setup
app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false }
}));

// Multer setup
const uploadDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ storage });

// Database connection pool
const db = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME
});

// Middleware: cek login
const requireLogin = (req, res, next) => {
    if (!req.session.userId) {
        return res.redirect('/login');
    }
    next();
};

// Routes

app.get('/', (req, res) => {
    if (req.session.userId) {
        return res.redirect('/dashboard');
    }
    res.redirect('/login');
});

// Register
app.get('/register', (req, res) => {
    res.render('register');
});

app.post('/register', async (req, res) => {
    const { username, email, password } = req.body;
    if (!username || !email || !password) {
        return res.status(400).send('Semua field wajib diisi');
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await db.execute(
            'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
            [username, email, hashedPassword]
        );
        res.redirect('/login');
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).send('Username atau email sudah digunakan');
        }
        console.error(err);
        res.status(500).send('Terjadi kesalahan server');
    }
});

// Login
app.get('/login', (req, res) => {
    res.render('login');
});

app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const [rows] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
        if (rows.length === 0) {
            return res.status(401).send('Email atau password salah');
        }

        const user = rows[0];
        const isValid = await bcrypt.compare(password, user.password);
        if (!isValid) {
            return res.status(401).send('Email atau password salah');
        }

        req.session.userId = user.id;
        req.session.username = user.username;
        res.redirect('/dashboard');
    } catch (err) {
        console.error(err);
        res.status(500).send('Terjadi kesalahan server');
    }
});

// Logout
app.get('/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/login');
    });
});

// Dashboard
app.get('/dashboard', requireLogin, async (req, res) => {
    try {
        const [files] = await db.execute(
            'SELECT id, originalname, filename, size, uploaded_at FROM files WHERE user_id = ? ORDER BY uploaded_at DESC',
            [req.session.userId]
        );
        res.render('dashboard', { username: req.session.username, files });
    } catch (err) {
        console.error(err);
        res.status(500).send('Gagal memuat file');
    }
});

// Upload
app.post('/upload', requireLogin, upload.single('file'), async (req, res) => {
    if (!req.file) {
        return res.status(400).send('File tidak ditemukan');
    }

    try {
        await db.execute(
            'INSERT INTO files (user_id, filename, originalname, path, size) VALUES (?, ?, ?, ?, ?)',
            [
                req.session.userId,
                req.file.filename,
                req.file.originalname,
                req.file.path,
                req.file.size
            ]
        );
        res.redirect('/dashboard');
    } catch (err) {
        console.error(err);
        res.status(500).send('Gagal mengupload file');
    }
});

// Download
app.get('/download/:fileId', requireLogin, async (req, res) => {
    const fileId = req.params.fileId;
    try {
        const [rows] = await db.execute(
            'SELECT * FROM files WHERE id = ? AND user_id = ?',
            [fileId, req.session.userId]
        );

        if (rows.length === 0) {
            return res.status(403).send('File tidak ditemukan atau tidak memiliki akses');
        }

        const file = rows[0];
        const filePath = path.join(__dirname, file.path);

        // Cek apakah file fisik ada
        try {
            await fsp.access(filePath);
        } catch {
            return res.status(404).send('File tidak ditemukan di server');
        }

        res.download(filePath, file.originalname);
    } catch (err) {
        console.error(err);
        res.status(500).send('Gagal mendownload file');
    }
});

// Delete
app.post('/delete/:fileId', requireLogin, async (req, res) => {
    const fileId = req.params.fileId;
    try {
        const [rows] = await db.execute(
            'SELECT path FROM files WHERE id = ? AND user_id = ?',
            [fileId, req.session.userId]
        );

        if (rows.length === 0) {
            return res.status(403).send('File tidak ditemukan atau tidak memiliki akses');
        }

        const filePath = rows[0].path;

        // Hapus dari database
        await db.execute('DELETE FROM files WHERE id = ?', [fileId]);

        // Hapus file fisik
        await fsp.unlink(filePath);

        res.redirect('/dashboard');
    } catch (err) {
        console.error(err);
        res.status(500).send('Gagal menghapus file');
    }
});

// Jalankan server
app.listen(PORT, () => {
    console.log(`✅ Server berjalan di http://localhost:${PORT}`);
});