const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const nodemailer = require('nodemailer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const sanitizeHtml = require('sanitize-html');
require('dotenv').config();

// ── Security: JWT Secret ──
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.warn('⚠ WARNING: JWT_SECRET is missing or too short. Set a strong secret in .env (min 32 chars)');
}
const SAFE_JWT_SECRET = JWT_SECRET || 'fallback-dev-only-' + require('crypto').randomBytes(16).toString('hex');

const app = express();
const PORT = process.env.PORT || 5000;

// ── Security: Input sanitizer helper ──
function sanitize(str) {
  if (!str) return str;
  return sanitizeHtml(str, {
    allowedTags: [],
    allowedAttributes: {},
    disallowedTagsMode: 'recursiveEscape',
  });
}

// Allow basic formatting in blog content (markdown-safe tags only)
function sanitizeBlogContent(str) {
  if (!str) return str;
  return sanitizeHtml(str, {
    allowedTags: ['b', 'i', 'em', 'strong', 'p', 'br', 'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'a', 'img', 'blockquote', 'code', 'pre', 'hr', 'table', 'thead', 'tbody', 'tr', 'th', 'td'],
    allowedAttributes: {
      'a': ['href', 'target', 'rel'],
      'img': ['src', 'alt', 'width', 'height'],
    },
    allowedSchemes: ['http', 'https', 'mailto'],
  });
}

// Configure multer for file uploads in memory for Vercel
const storage = multer.memoryStorage(); // Store files in memory instead of disk

const upload = multer({
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB limit
  fileFilter: function (req, file, cb) {
    const allowedTypes = /jpeg|jpg|png|gif|webp/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);

    if (mimetype && extname) {
      return cb(null, true);
    } else {
      cb(new Error('Only image files are allowed (JPEG, JPG, PNG, GIF, WebP)!'));
    }
  }
});

// For Vercel, we'll use a temporary directory if we need to write files
const os = require('os');
const tmpDir = os.tmpdir();
console.log('Using temporary directory for file operations:', tmpDir);

const allowedOrigins = [
  'http://localhost:8080',
  'https://neuvonsoftware.com',
  'https://www.neuvonsoftware.com',
  'https://neuvon-be.vercel.app'
];
// Middleware

app.use(cors({
  origin: function (origin, callback) {
    // Allow requests with no origin (like mobile apps or curl requests)
    if (!origin) return callback(null, true);

    if (allowedOrigins.some(allowedOrigin =>
      origin === allowedOrigin ||
      origin.startsWith(allowedOrigin.replace('https://', 'http://')) // Handle http->https redirects
    )) {
      return callback(null, true);
    }

    const msg = `The CORS policy for this site does not allow access from ${origin}`;
    return callback(new Error(msg), false);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  exposedHeaders: ['Content-Length', 'X-Foo', 'X-Bar'],
}));

app.options('*', cors());

// ── Security: Helmet (11 security headers) ──
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: false, // CSP handled by Vercel/frontend
}));

// Trust proxy (needed for Vercel + rate limiting)
app.set('trust proxy', 1);

// ── Security: Global Rate Limiter ──
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 200, // 200 requests per window
  message: { success: false, message: 'Too many requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
  validate: { trustProxy: false },
});
app.use(globalLimiter);

// ── Security: Login Brute Force Protection ──
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 login attempts
  message: { success: false, message: 'Too many login attempts. Please try again after 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
  validate: { trustProxy: false },
  keyGenerator: (req) => req.ip + ':login',
});

// ── Security: Contact Form Spam Protection ──
const contactLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 3, // 3 submissions
  message: { success: false, message: 'Too many submissions. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
  validate: { trustProxy: false },
  keyGenerator: (req) => req.ip + ':contact',
});

app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// Database configuration
const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'user',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'contact',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

// Create MySQL connection pool
const pool = mysql.createPool(dbConfig);

// ── Email Configuration ──────────────────────────────────────────────────

const transporter = nodemailer.createTransport({
  service: process.env.EMAIL_SERVICE || 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// Verify email connection on startup
transporter.verify()
  .then(() => console.log('✓ Email transporter ready'))
  .catch((err) => console.warn('⚠ Email transporter not configured:', err.message));

const TEAM_EMAILS = (process.env.TEAM_EMAIL || process.env.EMAIL_USER || 'hello@neuvonsoftware.com').split(',').map(e => e.trim());
const SENDER_EMAIL = process.env.EMAIL_USER;

// Send notification email to the team
async function sendTeamNotification({ name, email, message }) {
  const safeName = name.replace(/[<>]/g, '');
  const safeEmail = email.replace(/[<>]/g, '');
  const safeMessage = message.replace(/[<>]/g, '').replace(/&/g, '&amp;');

  const mailOptions = {
    from: { name: 'Neuvon Software', address: SENDER_EMAIL },
    sender: SENDER_EMAIL,
    to: TEAM_EMAILS,
    replyTo: safeEmail,
    subject: `New Contact Form Submission from ${safeName}`,
    text: `New Contact Form Submission\n\nName: ${safeName}\nEmail: ${safeEmail}\n\nMessage:\n${message}\n\n---\nReceived on ${new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })}\nNeuvon Software - neuvonsoftware.com`,
    html: `
      <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff;">
        <div style="background: #01234F; padding: 24px; text-align: center;">
          <h1 style="color: #ffffff; margin: 0; font-size: 20px; font-weight: 600;">New Contact Form Submission</h1>
        </div>
        <div style="padding: 24px;">
          <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse: collapse;">
            <tr>
              <td style="padding: 12px 0; border-bottom: 1px solid #e8ecef;">
                <strong style="color: #6b7280; font-size: 12px; text-transform: uppercase;">Name</strong><br/>
                <span style="color: #111827; font-size: 15px;">${safeName}</span>
              </td>
            </tr>
            <tr>
              <td style="padding: 12px 0; border-bottom: 1px solid #e8ecef;">
                <strong style="color: #6b7280; font-size: 12px; text-transform: uppercase;">Email</strong><br/>
                <a href="mailto:${safeEmail}" style="color: #00A39B; font-size: 15px; text-decoration: none;">${safeEmail}</a>
              </td>
            </tr>
            <tr>
              <td style="padding: 12px 0;">
                <strong style="color: #6b7280; font-size: 12px; text-transform: uppercase;">Message</strong><br/>
                <span style="color: #374151; font-size: 14px; line-height: 1.6; white-space: pre-wrap;">${safeMessage}</span>
              </td>
            </tr>
          </table>
        </div>
        <div style="padding: 16px 24px; text-align: center;">
          <a href="mailto:${safeEmail}?subject=Re: Your inquiry to Neuvon Software" style="display: inline-block; background: #00A39B; color: #ffffff; padding: 10px 24px; border-radius: 6px; text-decoration: none; font-size: 14px;">Reply to ${safeName}</a>
        </div>
        <div style="background: #f5f5f5; padding: 12px 24px; text-align: center;">
          <p style="margin: 0; font-size: 11px; color: #9ca3af;">Neuvon Software | neuvonsoftware.com | ${new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })}</p>
        </div>
      </div>
    `,
    headers: {
      'X-Mailer': 'Neuvon Software Contact Form',
      'X-Priority': '3',
    }
  };

  return transporter.sendMail(mailOptions);
}

// Send confirmation email to the user
async function sendUserConfirmation({ name, email }) {
  const safeName = name.replace(/[<>]/g, '');

  const mailOptions = {
    from: { name: 'Neuvon Software', address: SENDER_EMAIL },
    sender: SENDER_EMAIL,
    to: email,
    replyTo: SENDER_EMAIL,
    subject: `Thanks for reaching out, ${safeName} - Neuvon Software`,
    text: `Hi ${safeName},\n\nThanks for reaching out to Neuvon Software. We have received your message and will get back to you within 24 hours.\n\nIf your request is urgent, you can schedule a call here:\nhttps://cal.com/neuvon-software/\n\nIf you have any additional details, just reply to this email.\n\nLooking forward to connecting.\n\n-- Team Neuvon\nhello@neuvonsoftware.com\nhttps://neuvonsoftware.com\n\nIf you did not submit this request, please ignore this email.`,
    html: `
      <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff;">
        <div style="background: #01234F; padding: 24px; text-align: center;">
          <h1 style="color: #ffffff; margin: 0; font-size: 20px; font-weight: 600;">Thank You for Reaching Out</h1>
        </div>
        <div style="padding: 24px;">
          <p style="font-size: 15px; color: #374151; line-height: 1.7; margin: 0 0 16px;">Hi <strong>${safeName}</strong>,</p>
          <p style="font-size: 14px; color: #374151; line-height: 1.7; margin: 0 0 16px;">Thanks for reaching out to Neuvon Software. We have received your message and our team will get back to you within <strong>24 hours</strong>.</p>
          <p style="font-size: 14px; color: #374151; line-height: 1.7; margin: 0 0 16px;">If your request is urgent, you can schedule a call with us:</p>
          <p style="text-align: center; margin: 20px 0;">
            <a href="https://cal.com/neuvon-software/" style="display: inline-block; background: #00A39B; color: #ffffff; padding: 10px 24px; border-radius: 6px; text-decoration: none; font-size: 14px;">Schedule a Call</a>
          </p>
          <p style="font-size: 14px; color: #374151; line-height: 1.7; margin: 0 0 16px;">If you have any additional details, just reply to this email.</p>
          <p style="font-size: 14px; color: #374151; line-height: 1.7; margin: 16px 0 0;">Looking forward to connecting.</p>
          <p style="font-size: 14px; color: #374151; line-height: 1.7; margin: 4px 0 0;"><strong>-- Team Neuvon</strong></p>
        </div>
        <div style="background: #f5f5f5; padding: 12px 24px; text-align: center;">
          <p style="margin: 0 0 4px; font-size: 11px; color: #9ca3af;">Neuvon Software | AI Automation and Custom Software Development</p>
          <p style="margin: 0; font-size: 11px; color: #9ca3af;">Indore, India | <a href="https://neuvonsoftware.com" style="color: #9ca3af;">neuvonsoftware.com</a></p>
          <p style="margin: 8px 0 0; font-size: 10px; color: #c0c0c0;">If you did not submit this request, please ignore this email.</p>
        </div>
      </div>
    `,
    headers: {
      'X-Mailer': 'Neuvon Software Contact Form',
      'X-Priority': '3',
    }
  };

  return transporter.sendMail(mailOptions);
}

// Create contacts table if it doesn't exist
async function createContactsTable() {
  try {
    const connection = await pool.getConnection();

    const createTableQuery = `
      CREATE TABLE IF NOT EXISTS contacts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255) NOT NULL,
        message TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
      )
    `;

    await connection.execute(createTableQuery);
    connection.release();
    console.log('Contacts table created or already exists');
  } catch (error) {
    console.error('Error creating contacts table:', error);
  }
}

// Create blogs table if it doesn't exist
async function createBlogsTable() {
  try {
    const connection = await pool.getConnection();

    const createTableQuery = `
      CREATE TABLE IF NOT EXISTS blogs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        slug VARCHAR(255) UNIQUE NOT NULL,
        title VARCHAR(500) NOT NULL,
        excerpt TEXT NOT NULL,
        content LONGTEXT NOT NULL,
        cover_image LONGTEXT,
        author_name VARCHAR(255) NOT NULL,
        author_role VARCHAR(255) NOT NULL,
        author_image VARCHAR(255),
        category VARCHAR(100) NOT NULL,
        tags JSON,
        read_time VARCHAR(50) NOT NULL,
        published_at DATE NOT NULL,
        status ENUM('draft', 'published') DEFAULT 'draft',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_slug (slug),
        INDEX idx_category (category),
        INDEX idx_status (status),
        INDEX idx_published_at (published_at)
      )
    `;

    await connection.execute(createTableQuery);

    // Add author_image column if it doesn't exist (for existing tables)
    try {
      const [authorImageColumns] = await connection.execute(`
        SHOW COLUMNS FROM blogs LIKE 'author_image'
      `);

      if (authorImageColumns.length === 0) {
        await connection.execute(`
          ALTER TABLE blogs 
          ADD COLUMN author_image VARCHAR(255) AFTER author_role
        `);
        console.log('✓ Author_image column added successfully');
      } else {
        console.log('✓ Author_image column already exists');
      }
    } catch (alterError) {
      console.error('Error checking/adding author_image column:', alterError.message);
    }

    // Add cover_image column if it doesn't exist (for existing tables)
    try {
      const [coverImageColumns] = await connection.execute(`
        SHOW COLUMNS FROM blogs LIKE 'cover_image'
      `);

      if (coverImageColumns.length === 0) {
        await connection.execute(`
          ALTER TABLE blogs 
          ADD COLUMN cover_image LONGTEXT AFTER content
        `);
        console.log('✓ Cover_image column added successfully');
      } else {
        console.log('✓ Cover_image column already exists');
      }
    } catch (alterError) {
      console.error('Error checking/adding cover_image column:', alterError.message);
    }

    connection.release();
    console.log('✓ Blogs table ready');
  } catch (error) {
    console.error('Error creating blogs table:', error);
  }
}

// Create admins table if it doesn't exist
async function createAdminsTable() {
  try {
    const connection = await pool.getConnection();

    const createTableQuery = `
      CREATE TABLE IF NOT EXISTS admins (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255) UNIQUE NOT NULL,
        password VARCHAR(255) NOT NULL,
        role ENUM('super_admin', 'admin', 'editor') DEFAULT 'admin',
        is_active BOOLEAN DEFAULT true,
        last_login TIMESTAMP NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_email (email)
      )
    `;

    await connection.execute(createTableQuery);
    connection.release();
    console.log('✓ Admins table ready');
  } catch (error) {
    console.error('Error creating admins table:', error);
  }
}

// Seed the first admin user
async function seedDefaultAdmin() {
  try {
    const connection = await pool.getConnection();

    const [existing] = await connection.execute(
      'SELECT id FROM admins WHERE email = ?',
      ['praveenpatidar7692@gmail.com']
    );

    if (existing.length === 0) {
      const hashedPassword = await bcrypt.hash('neuvon@praveen7692', 12);
      await connection.execute(
        'INSERT INTO admins (name, email, password, role) VALUES (?, ?, ?, ?)',
        ['Praveen Patidar', 'praveenpatidar7692@gmail.com', hashedPassword, 'super_admin']
      );
      console.log('✓ Default admin user created');
    } else {
      console.log('✓ Default admin already exists');
    }

    connection.release();
  } catch (error) {
    console.error('Error seeding admin:', error);
  }
}

// Create SEO pages table
async function createSeoTable() {
  try {
    const connection = await pool.getConnection();

    await connection.execute(`
      CREATE TABLE IF NOT EXISTS seo_pages (
        id INT AUTO_INCREMENT PRIMARY KEY,
        page_slug VARCHAR(100) UNIQUE NOT NULL,
        page_name VARCHAR(100) NOT NULL,
        title VARCHAR(200),
        description VARCHAR(500),
        keywords TEXT,
        og_title VARCHAR(200),
        og_description VARCHAR(500),
        og_image VARCHAR(1000),
        og_type VARCHAR(50) DEFAULT 'website',
        twitter_title VARCHAR(200),
        twitter_description VARCHAR(500),
        canonical_path VARCHAR(500),
        noindex BOOLEAN DEFAULT FALSE,
        structured_data JSON,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_page_slug (page_slug)
      )
    `);

    // Seed default pages if table is empty
    const [existing] = await connection.execute('SELECT COUNT(*) as count FROM seo_pages');
    if (existing[0].count === 0) {
      const seedPages = [
        ['home', 'Home', 'NeuvonSoftware — AI Automation & Custom Software Development Agency', 'We help startups and enterprises automate workflows, build intelligent platforms and scale faster using AI and modern tech. From smart systems to stunning interfaces, we make tech work like magic.', 'AI automation agency, workflow automation, custom software development, web app development, AI-powered solutions, NeuvonSoftware', '/'],
        ['services', 'Services', 'Our Services — AI Automation & Custom Software | NeuvonSoftware', 'From AI-powered automation and intelligent workflows to custom web and mobile app development — we build solutions that scale your business.', 'AI automation services, custom software development, workflow automation, web app development, mobile app development', '/services'],
        ['product', 'Products', 'Products — AI-Powered Solutions & Platforms | NeuvonSoftware', 'Explore our suite of AI-powered products designed to automate workflows, boost productivity and transform how businesses operate.', 'AI products, AI-powered platforms, automation tools, business automation software, SaaS solutions', '/product'],
        ['about', 'About Us', 'About Us — Meet Team Neuvon | NeuvonSoftware', 'NeuvonSoftware is an AI automation and custom software development agency based in Indore, India. We help businesses build intelligent systems that scale.', 'about NeuvonSoftware, AI automation agency India, software development team, tech company Indore', '/about'],
        ['contact', 'Contact Us', 'Contact Us — Get in Touch | NeuvonSoftware', 'Have a project in mind? Contact NeuvonSoftware to discuss AI automation, custom software development, or schedule a free consultation.', 'contact NeuvonSoftware, get in touch, AI automation consultation, software development inquiry', '/contact'],
        ['blog', 'Blog', 'Blog — Insights on AI, Automation & Software Development | NeuvonSoftware', 'Read the latest insights on AI automation, software development best practices, and how modern technology is transforming businesses.', 'AI blog, software development blog, automation insights, tech blog, NeuvonSoftware blog', '/blog'],
        ['terms-of-service', 'Terms of Service', 'Terms of Service | NeuvonSoftware', 'Read the terms and conditions for using NeuvonSoftware services and platforms.', 'terms of service, legal, NeuvonSoftware terms', '/terms-of-service'],
      ];

      for (const [slug, name, title, desc, keywords, path] of seedPages) {
        await connection.execute(
          `INSERT INTO seo_pages (page_slug, page_name, title, description, keywords, canonical_path) VALUES (?, ?, ?, ?, ?, ?)`,
          [slug, name, title, desc, keywords, path]
        );
      }
      console.log('✓ SEO pages seeded with defaults');
    }

    connection.release();
    console.log('✓ SEO pages table ready');
  } catch (error) {
    console.error('Error creating SEO pages table:', error);
  }
}

// Add blog SEO columns migration
async function addBlogSeoColumns() {
  try {
    const connection = await pool.getConnection();
    const columns = ['meta_title', 'meta_description', 'meta_keywords'];
    
    for (const col of columns) {
      try {
        const [rows] = await connection.execute(`SHOW COLUMNS FROM blogs LIKE '${col}'`);
        if (rows.length === 0) {
          const type = col === 'meta_keywords' ? 'TEXT' : (col === 'meta_description' ? 'VARCHAR(500)' : 'VARCHAR(200)');
          await connection.execute(`ALTER TABLE blogs ADD COLUMN ${col} ${type}`);
          console.log(`✓ Blog column ${col} added`);
        }
      } catch (e) {
        // Column check failed, skip
      }
    }
    
    connection.release();
  } catch (error) {
    console.error('Error adding blog SEO columns:', error);
  }
}

// Initialize database
createContactsTable();
createBlogsTable().then(() => addBlogSeoColumns());
createAdminsTable().then(() => seedDefaultAdmin());
createSeoTable();

// API Routes
app.post('/api/contact', contactLimiter, async (req, res) => {
  try {
    const { name: rawName, email: rawEmail, message: rawMessage } = req.body;
    
    // Sanitize inputs
    const name = sanitize(rawName);
    const email = sanitize(rawEmail);
    const message = sanitize(rawMessage);
    // Validate required fields
    if (!name || !email || !message) {
      return res.status(400).json({
        success: false,
        message: 'Name, email, and message are required fields'
      });
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({
        success: false,
        message: 'Please provide a valid email address'
      });
    }

    // Insert contact into database
    const connection = await pool.getConnection();

    const insertQuery = `
      INSERT INTO contacts (name, email, message)
      VALUES (?, ?, ?)
    `;

    const [result] = await connection.execute(insertQuery, [name, email, message]);
    connection.release();

    console.log('New contact saved:', { id: result.insertId, name, email });

    // Send emails asynchronously (don't block the response)
    const emailData = { name, email, message };

    // 1. Notify team
    sendTeamNotification(emailData)
      .then(() => console.log('✓ Team notification email sent for:', name))
      .catch((err) => console.error('✗ Team notification email failed:', err.message));

    // 2. Send user confirmation
    sendUserConfirmation(emailData)
      .then(() => console.log('✓ User confirmation email sent to:', email))
      .catch((err) => console.error('✗ User confirmation email failed:', err.message));

    res.status(201).json({
      success: true,
      message: 'Contact form submitted successfully',
      data: {
        id: result.insertId,
        name,
        email,
        message,
        created_at: new Date()
      }
    });

  } catch (error) {
    console.error('Error saving contact:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error. Please try again later.'
    });
  }
});

// ============ AUTH MIDDLEWARE & ENDPOINTS ============

// JWT Auth middleware
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      success: false,
      message: 'Access denied. No token provided.'
    });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, SAFE_JWT_SECRET);
    req.admin = decoded;
    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: 'Invalid or expired token.'
    });
  }
}

// Admin login (rate-limited: 5 attempts per 15 min)
app.post('/api/admin/login', loginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Email and password are required'
      });
    }

    const connection = await pool.getConnection();
    const [rows] = await connection.execute(
      'SELECT * FROM admins WHERE email = ? AND is_active = true',
      [email]
    );
    connection.release();

    if (rows.length === 0) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    const admin = rows[0];
    const isPasswordValid = await bcrypt.compare(password, admin.password);

    if (!isPasswordValid) {
      console.warn(`⚠ Failed login attempt for ${email} from IP: ${req.ip}`);
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    // Update last login
    const conn2 = await pool.getConnection();
    await conn2.execute('UPDATE admins SET last_login = NOW() WHERE id = ?', [admin.id]);
    conn2.release();

    // Generate JWT (expires in 24 hours)
    const token = jwt.sign(
      { id: admin.id, email: admin.email, name: admin.name, role: admin.role },
      SAFE_JWT_SECRET,
      { expiresIn: '24h' }
    );

    console.log('Admin logged in:', admin.email);

    res.json({
      success: true,
      message: 'Login successful',
      data: {
        token,
        admin: {
          id: admin.id,
          name: admin.name,
          email: admin.email,
          role: admin.role
        }
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Verify token endpoint
app.get('/api/admin/verify', authMiddleware, (req, res) => {
  res.json({
    success: true,
    data: { admin: req.admin }
  });
});

// Get all contacts (admin endpoint — protected)
app.get('/api/contacts', authMiddleware, async (req, res) => {
  try {
    const connection = await pool.getConnection();

    const selectQuery = 'SELECT * FROM contacts ORDER BY created_at DESC';
    const [rows] = await connection.execute(selectQuery);
    connection.release();

    res.json({
      success: true,
      data: rows
    });

  } catch (error) {
    console.error('Error fetching contacts:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// ============ BLOG API ENDPOINTS ============

// Upload blog cover image
app.post('/api/upload-blog-image', upload.single('image'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: 'No file uploaded'
      });
    }

    // For Vercel, we'll use a cloud storage solution like AWS S3 or Cloudinary in production
    // For now, we'll just return a success response with file details
    // In a production environment, you should upload to a cloud storage service here

    // Example response (modify as needed for your frontend)
    res.status(200).json({
      success: true,
      message: 'File uploaded successfully',
      // Return the file buffer as base64 for the frontend to handle
      // In production, you would return the URL of the uploaded file in cloud storage
      file: {
        originalname: req.file.originalname,
        mimetype: req.file.mimetype,
        size: req.file.size,
        // In a real app, you would upload to S3/Cloudinary and return the URL
        // For now, we'll just send a placeholder
        url: `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`,
        // In production, replace the above with something like:
        // url: `https://your-cloud-storage-bucket.s3.amazonaws.com/${Date.now()}-${req.file.originalname}`
      }
    });
  } catch (error) {
    console.error('Error uploading file:', error);
    res.status(500).json({
      success: false,
      message: 'Error uploading file'
    });
  }
});

// Get all published blogs
app.get('/api/blogs', async (req, res) => {
  try {
    const connection = await pool.getConnection();

    const selectQuery = `
      SELECT id, slug, title, excerpt, cover_image, author_name, author_role, author_image,
             category, tags, read_time, published_at, created_at
      FROM blogs 
      WHERE status = 'published'
      ORDER BY published_at DESC
    `;
    const [rows] = await connection.execute(selectQuery);
    connection.release();

    // Parse JSON tags
    const blogs = rows.map(blog => ({
      ...blog,
      tags: typeof blog.tags === 'string' ? JSON.parse(blog.tags) : blog.tags
    }));

    res.json({
      success: true,
      data: blogs
    });

  } catch (error) {
    console.error('Error fetching blogs:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Get single blog by slug
app.get('/api/blogs/:slug', async (req, res) => {
  try {
    const { slug } = req.params;
    const connection = await pool.getConnection();

    const selectQuery = `
      SELECT * FROM blogs 
      WHERE slug = ? AND status = 'published'
    `;
    const [rows] = await connection.execute(selectQuery, [slug]);
    connection.release();

    if (rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: 'Blog post not found'
      });
    }

    const blog = {
      ...rows[0],
      tags: typeof rows[0].tags === 'string' ? JSON.parse(rows[0].tags) : rows[0].tags
    };

    res.json({
      success: true,
      data: blog
    });

  } catch (error) {
    console.error('Error fetching blog:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Get all blogs (admin - includes drafts)
app.get('/api/admin/blogs', authMiddleware, async (req, res) => {
  try {
    const connection = await pool.getConnection();

    const selectQuery = 'SELECT * FROM blogs ORDER BY created_at DESC';
    const [rows] = await connection.execute(selectQuery);
    connection.release();

    const blogs = rows.map(blog => ({
      ...blog,
      tags: typeof blog.tags === 'string' ? JSON.parse(blog.tags) : blog.tags
    }));

    res.json({
      success: true,
      data: blogs
    });

  } catch (error) {
    console.error('Error fetching blogs:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Create new blog
app.post('/api/admin/blogs', authMiddleware, async (req, res) => {
  try {
    const {
      slug, title, excerpt, content, cover_image, author_name, author_role, author_image,
      category, tags, read_time, published_at, status,
      meta_title, meta_description, meta_keywords
    } = req.body;

    // Validate required fields
    if (!slug || !title || !excerpt || !content || !author_name ||
      !author_role || !category || !read_time || !published_at) {
      return res.status(400).json({
        success: false,
        message: 'All required fields must be provided'
      });
    }

    const connection = await pool.getConnection();

    const insertQuery = `
      INSERT INTO blogs (
        slug, title, excerpt, content, cover_image, author_name, author_role, author_image,
        category, tags, read_time, published_at, status,
        meta_title, meta_description, meta_keywords
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `;

    const tagsJson = JSON.stringify(tags || []);
    const [result] = await connection.execute(insertQuery, [
      sanitize(slug), sanitize(title), sanitize(excerpt), sanitizeBlogContent(content), cover_image || null, sanitize(author_name), sanitize(author_role), author_image || null,
      category, tagsJson, read_time, published_at, status || 'draft',
      sanitize(meta_title) || null, sanitize(meta_description) || null, sanitize(meta_keywords) || null
    ]);
    connection.release();

    console.log('New blog created:', { id: result.insertId, slug, title });

    res.status(201).json({
      success: true,
      message: 'Blog created successfully',
      data: {
        id: result.insertId,
        slug
      }
    });

  } catch (error) {
    console.error('Error creating blog:', error);
    if (error.code === 'ER_DUP_ENTRY') {
      return res.status(400).json({
        success: false,
        message: 'A blog with this slug already exists'
      });
    }
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Update blog
app.put('/api/admin/blogs/:id', authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    const {
      slug, title, excerpt, content, cover_image, author_name, author_role, author_image,
      category, tags, read_time, published_at, status,
      meta_title, meta_description, meta_keywords
    } = req.body;

    const connection = await pool.getConnection();

    const updateQuery = `
      UPDATE blogs SET
        slug = ?, title = ?, excerpt = ?, content = ?, cover_image = ?,
        author_name = ?, author_role = ?, author_image = ?, category = ?,
        tags = ?, read_time = ?, published_at = ?, status = ?,
        meta_title = ?, meta_description = ?, meta_keywords = ?
      WHERE id = ?
    `;

    const tagsJson = JSON.stringify(tags || []);
    const [result] = await connection.execute(updateQuery, [
      sanitize(slug), sanitize(title), sanitize(excerpt), sanitizeBlogContent(content), cover_image || null, sanitize(author_name), sanitize(author_role), author_image || null,
      category, tagsJson, read_time, published_at, status || 'draft',
      sanitize(meta_title) || null, sanitize(meta_description) || null, sanitize(meta_keywords) || null, id
    ]);
    connection.release();

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: 'Blog not found'
      });
    }

    res.json({
      success: true,
      message: 'Blog updated successfully'
    });

  } catch (error) {
    console.error('Error updating blog:', error);
    if (error.code === 'ER_DUP_ENTRY') {
      return res.status(400).json({
        success: false,
        message: 'A blog with this slug already exists'
      });
    }
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Delete blog
app.delete('/api/admin/blogs/:id', authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    const connection = await pool.getConnection();

    const deleteQuery = 'DELETE FROM blogs WHERE id = ?';
    const [result] = await connection.execute(deleteQuery, [id]);
    connection.release();

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: 'Blog not found'
      });
    }

    res.json({
      success: true,
      message: 'Blog deleted successfully'
    });

  } catch (error) {
    console.error('Error deleting blog:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error'
    });
  }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({
    success: true,
    message: 'Server is running',
    timestamp: new Date()
  });
});

// Default route
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: 'API Server is running',
    endpoints: {
      contact: {
        'POST /api/contact': 'Submit contact form',
        'GET /api/contacts': 'Get all contacts (admin)'
      },
      blog: {
        'GET /api/blogs': 'Get all published blogs',
        'GET /api/blogs/:slug': 'Get single blog by slug',
        'GET /api/admin/blogs': 'Get all blogs including drafts (admin)',
        'POST /api/admin/blogs': 'Create new blog (admin)',
        'PUT /api/admin/blogs/:id': 'Update blog (admin)',
        'DELETE /api/admin/blogs/:id': 'Delete blog (admin)'
      },
      'GET /api/health': 'Health check'
    }
  });
});

// ── SEO Management API ──────────────────────────────────────────────────

// Get all page SEO settings (admin only)
app.get('/api/seo/pages', authMiddleware, async (req, res) => {
  try {
    const connection = await pool.getConnection();
    const [rows] = await connection.execute(
      'SELECT * FROM seo_pages ORDER BY id ASC'
    );
    connection.release();
    res.json({ success: true, data: rows });
  } catch (error) {
    console.error('Error fetching SEO pages:', error);
    res.status(500).json({ success: false, message: 'Error fetching SEO pages' });
  }
});

// Get SEO for a specific page (public — used by frontend hook)
app.get('/api/seo/page/:slug', async (req, res) => {
  try {
    const connection = await pool.getConnection();
    const [rows] = await connection.execute(
      'SELECT * FROM seo_pages WHERE page_slug = ? LIMIT 1',
      [req.params.slug]
    );
    connection.release();

    if (rows.length === 0) {
      return res.json({ success: true, data: null });
    }

    res.json({ success: true, data: rows[0] });
  } catch (error) {
    console.error('Error fetching page SEO:', error);
    res.status(500).json({ success: false, message: 'Error fetching page SEO' });
  }
});

// Update SEO for a specific page (admin only)
app.put('/api/seo/page/:slug', authMiddleware, async (req, res) => {
  try {
    const {
      title, description, keywords,
      og_title, og_description, og_image, og_type,
      twitter_title, twitter_description,
      canonical_path, noindex, structured_data
    } = req.body;

    const connection = await pool.getConnection();
    
    const [existing] = await connection.execute(
      'SELECT id FROM seo_pages WHERE page_slug = ?',
      [req.params.slug]
    );

    if (existing.length === 0) {
      connection.release();
      return res.status(404).json({ success: false, message: 'Page not found' });
    }

    await connection.execute(
      `UPDATE seo_pages SET 
        title = COALESCE(?, title),
        description = COALESCE(?, description),
        keywords = COALESCE(?, keywords),
        og_title = ?,
        og_description = ?,
        og_image = ?,
        og_type = COALESCE(?, og_type),
        twitter_title = ?,
        twitter_description = ?,
        canonical_path = COALESCE(?, canonical_path),
        noindex = COALESCE(?, noindex),
        structured_data = ?
      WHERE page_slug = ?`,
      [
        sanitize(title), sanitize(description), sanitize(keywords),
        sanitize(og_title) || null, sanitize(og_description) || null, og_image || null,
        og_type, sanitize(twitter_title) || null, sanitize(twitter_description) || null,
        sanitize(canonical_path), noindex !== undefined ? noindex : null,
        structured_data ? JSON.stringify(structured_data) : null,
        req.params.slug
      ]
    );

    const [updated] = await connection.execute(
      'SELECT * FROM seo_pages WHERE page_slug = ?',
      [req.params.slug]
    );
    connection.release();

    console.log(`✓ SEO updated for page: ${req.params.slug}`);
    res.json({ success: true, data: updated[0] });
  } catch (error) {
    console.error('Error updating page SEO:', error);
    res.status(500).json({ success: false, message: 'Error updating page SEO' });
  }
});

// ── Dynamic Sitemap.xml ──────────────────────────────────────────────────

app.get('/api/sitemap.xml', async (req, res) => {
  try {
    const connection = await pool.getConnection();
    const [blogs] = await connection.execute(
      `SELECT slug, updated_at FROM blogs WHERE status = 'published' ORDER BY published_at DESC`
    );
    connection.release();

    const baseUrl = 'https://neuvonsoftware.com';
    const today = new Date().toISOString().split('T')[0];

    // Static pages
    const staticPages = [
      { loc: '/', changefreq: 'weekly', priority: '1.0' },
      { loc: '/services', changefreq: 'monthly', priority: '0.8' },
      { loc: '/product', changefreq: 'monthly', priority: '0.8' },
      { loc: '/about', changefreq: 'monthly', priority: '0.7' },
      { loc: '/contact', changefreq: 'monthly', priority: '0.7' },
      { loc: '/blog', changefreq: 'daily', priority: '0.9' },
      { loc: '/terms-of-service', changefreq: 'yearly', priority: '0.3' },
    ];

    let xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xsi:schemaLocation="http://www.sitemaps.org/schemas/sitemap/0.9
                          http://www.sitemaps.org/schemas/sitemap/0.9/sitemap.xsd">`;

    // Add static pages
    for (const page of staticPages) {
      xml += `
  <url>
    <loc>${baseUrl}${page.loc}</loc>
    <lastmod>${today}</lastmod>
    <changefreq>${page.changefreq}</changefreq>
    <priority>${page.priority}</priority>
  </url>`;
    }

    // Add blog posts
    for (const blog of blogs) {
      const lastmod = blog.updated_at
        ? new Date(blog.updated_at).toISOString().split('T')[0]
        : today;
      xml += `
  <url>
    <loc>${baseUrl}/blog/${blog.slug}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.6</priority>
  </url>`;
    }

    xml += `
</urlset>`;

    res.set('Content-Type', 'application/xml');
    res.set('Cache-Control', 'public, max-age=3600'); // Cache for 1 hour
    res.send(xml);
  } catch (error) {
    console.error('Error generating sitemap:', error);
    res.status(500).send('Error generating sitemap');
  }
});

// ── Blog Meta for Social Crawlers ──────────────────────────────────────

app.get('/api/blog-meta/:slug', async (req, res) => {
  try {
    const connection = await pool.getConnection();
    const [rows] = await connection.execute(
      `SELECT slug, title, excerpt, cover_image, author_name, published_at, category, tags
       FROM blogs WHERE slug = ? AND status = 'published' LIMIT 1`,
      [req.params.slug]
    );
    connection.release();

    if (rows.length === 0) {
      return res.status(404).json({ success: false, message: 'Blog not found' });
    }

    const blog = rows[0];
    const baseUrl = 'https://neuvonsoftware.com';
    
    // Don't return base64 images as OG image — use logo fallback
    const ogImage = blog.cover_image && !blog.cover_image.startsWith('data:')
      ? blog.cover_image
      : `${baseUrl}/logo.png`;

    res.json({
      success: true,
      data: {
        title: `${blog.title} | NeuvonSoftware Blog`,
        description: blog.excerpt,
        url: `${baseUrl}/blog/${blog.slug}`,
        image: ogImage,
        author: blog.author_name,
        publishedAt: blog.published_at,
        category: blog.category,
        tags: blog.tags,
      }
    });
  } catch (error) {
    console.error('Error fetching blog meta:', error);
    res.status(500).json({ success: false, message: 'Error fetching blog meta' });
  }
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({
    success: false,
    message: 'Something went wrong!'
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
  console.log(`API endpoints:`);
  console.log(`  POST http://localhost:${PORT}/api/contact`);
  console.log(`  GET  http://localhost:${PORT}/api/contacts`);
  console.log(`  GET  http://localhost:${PORT}/api/health`);
});

module.exports = app;
