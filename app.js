const express = require('express')
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const fsp = fs.promises;
const crypto = require('crypto');
const axios = require('axios');
const qs = require('querystring');
const app = express()
const port = 3000
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.set('trust proxy', 1); 

async function generateFileHash(filePath, algorithm = 'sha256', encoding = 'hex') {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash(algorithm);
    const stream = fs.createReadStream(filePath);

    stream.on('data', (chunk) => {
      hash.update(chunk);
    });

    stream.on('end', () => {
      resolve(hash.digest(encoding));
    });

    stream.on('error', (err) => {
      reject(err);
    });
  });
}

async function loadJsonFromFileNode(filePath) {
  try {
    const fileContent = await fsp.readFile(filePath, 'utf8');
    const jsObject = JSON.parse(fileContent);
    return jsObject;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    console.error('Error loading JSON file:', error);
    return null;
  }
}

// Ensure uploads directory exists
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// Serve static uploads (optional)
app.use('/uploads', express.static(uploadsDir));
const { rateLimit } = require("express-rate-limit");
app.post('/wipe', async (req, res) => { 
  console.log('Received body:', req.body);
  // Expect hCaptcha response token in the form field `h-captcha-response`
    const token = req.body['h-captcha-response'];
    if (!token) {
      // If a file was already saved by multer, remove it.
      if (req.file) {
        fsp.unlink(req.file.path).catch(() => {});
      }
      return res.status(400).send('Missing hCaptcha token. Please complete the CAPTCHA.');
    }

    const verification = await verifyHcaptcha(token, req.ip);
  if(verification.success !== true){
    return res.status(403).send("hCaptcha verification failed");
  } else{
    console.log("hCaptcha verification succeeded");
    const key = req.body.key;
  if (!key) {
    return res.status(400).send("Missing key");
  }

  if (key !== process.env.WIPE_KEY) {
    return res.status(403).send("Invalid key");
  }

  // Clear files.json
  await fsp.writeFile(
    path.join(__dirname, 'files.json'),
    JSON.stringify({ files: [] }, null, 2)
  );

  // Delete uploaded files
  const uploadDir = path.join(__dirname, 'uploads');
  const files = await fsp.readdir(uploadDir);

  for (const file of files) {
    await fsp.unlink(path.join(uploadDir, file));
  }

  return res.send("Wipe complete");
  }
  
});
const limiter = rateLimit({
    windowMs: 1000, // 1 second
    limit: 20, // Limit each IP to 20 requests per window
    message: "Too many requests from this IP, please try again after 1 second.",
    standardHeaders: true, // Add the `RateLimit-*` headers to the response
    legacyHeaders: false, // Disable the `X-RateLimit-*` headers
});
app.use(limiter);

// hCaptcha secret (set via environment variable in production)
const HCAPTCHA_SECRET = process.env.HCAPTCHA_SECRET || 'ES_c2e2ce3e3cc24a0480283646c0ecfef1';

async function verifyHcaptcha(token, remoteip) {
  try {
    const res = await axios.post(
  'https://hcaptcha.com/siteverify',
  qs.stringify({
    secret: HCAPTCHA_SECRET,
    response: token,
    remoteip
  }),
  {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
  }
);
    return res.data;
  } catch (err) {
    console.error('hCaptcha verification request failed:', err && err.message);
    return { success: false };
  }
}
// Serve index.html from project root if present
app.get('/', (req, res) => {
  const indexPath = path.join(__dirname, 'index.html');
  return res.sendFile(indexPath);
});
app.get('/allfiles', (req, res) => {
  const indexPath = path.join(__dirname, 'files.json');
  return res.sendFile(indexPath);
});
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    crypto.randomBytes(16, (err, buf) => {
      if (err) {
        return cb(err);
      }
      const uniqueSuffix = buf.toString('hex');
      const extension = path.extname(file.originalname).toLowerCase();
      cb(null, uniqueSuffix + extension);
    });
  },
});

const upload = multer({ storage: storage });

app.post('/uploadfile', upload.single('file'), async (req, res) => {
  try {
    // Expect hCaptcha response token in the form field `h-captcha-response`
    const token = req.body['h-captcha-response'];
    if (!token) {
      // If a file was already saved by multer, remove it.
      if (req.file) {
        fsp.unlink(req.file.path).catch(() => {});
      }
      return res.status(400).send('Missing hCaptcha token. Please complete the CAPTCHA.');
    }

    const verification = await verifyHcaptcha(token, req.ip);
    console.log('hCaptcha verification:', verification);

    if (!verification || !verification.success) {
      if (req.file) {
        fsp.unlink(req.file.path).catch(() => {});
      }
      return res.status(403).send('Failed hCaptcha verification');
    }

    if (!req.file) {
      return res.status(400).send('No file uploaded. Use form field name "file".');
    }

    console.log('File uploaded:', req.file);
    console.log('Other form fields:', req.body);

    const absolutePath = req.file.path;
    const md5hash = await generateFileHash(absolutePath, 'md5', 'hex');

    // Load or initialize files.json
    const filesJsonPath = path.join(__dirname, 'files.json');
    const existing = await loadJsonFromFileNode(filesJsonPath) || { files: [] };
    const entry = {
      name: req.file.originalname,
      path: path.join(req.file.filename),
      md5: md5hash,
      size: req.file.size
    };
    existing.files.push(entry);
    await fsp.writeFile(filesJsonPath, JSON.stringify(existing, null, 2), 'utf8');

    return res.json({ message: 'file uploaded', file: entry });
  } catch (err) {
    console.error('Upload error:', err);
    return res.status(500).send('Internal server error');
  }
});
app.get('/files', async (req, res) => {
  res.sendFile(path.join(__dirname, 'uploads', req.query.name));
})
app.listen(port, () => {
  console.log(`Example app listening on port ${port}`)
})
