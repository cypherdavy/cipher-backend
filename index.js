const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { exec } = require('child_process');
const util = require('util');
const execPromise = util.promisify(exec);
const axios = require('axios');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors());
app.use(express.json());

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  message: { error: 'Too many requests' }
});
app.use('/api/', limiter);

app.get('/api/status', (req, res) => {
  res.json({ status: 'Cipher Backend is live!', timestamp: new Date().toISOString() });
});

app.post('/api/curl', async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: 'Missing url' });
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    return res.status(400).json({ error: 'Only HTTP/HTTPS URLs allowed' });
  }
  try {
    const response = await axios.get(url, { timeout: 10000, maxRedirects: 5 });
    let body = typeof response.data === 'string' ? response.data : JSON.stringify(response.data, null, 2);
    const truncated = body.length > 5000 ? body.slice(0, 5000) + '\n... [truncated]' : body;
    res.json({ status: response.status, headers: response.headers, body: truncated });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/nmap', async (req, res) => {
  const { target } = req.body;
  if (!target) return res.status(400).json({ error: 'Missing target' });
  const safeTarget = target.replace(/[^a-zA-Z0-9.\-]/g, '');
  if (safeTarget !== target) return res.status(400).json({ error: 'Invalid characters' });
  try {
    const { stdout, stderr } = await execPromise(`nmap -F ${safeTarget}`);
    res.json({ output: stdout, error: stderr });
  } catch (error) {
    res.status(500).json({ output: error.stdout, error: error.stderr });
  }
});

app.post('/api/python', async (req, res) => {
  let { script } = req.body;
  if (!script) return res.status(400).json({ error: 'Missing script' });
  const dangerous = ['os.system', 'subprocess', '__import__', 'eval(', 'exec(', 'open(', 'file('];
  for (const bad of dangerous) {
    if (script.includes(bad)) return res.status(403).json({ error: `Forbidden: ${bad}` });
  }
  if (script.length > 2000) return res.status(400).json({ error: 'Script too long' });
  try {
    const { stdout, stderr } = await execPromise(`python3 -c "${script.replace(/"/g, '\\"')}"`);
    res.json({ output: stdout, error: stderr });
  } catch (error) {
    res.status(500).json({ output: error.stdout, error: error.stderr });
  }
});

app.post('/api/whois', async (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).json({ error: 'Missing domain' });
  try {
    const response = await axios.get(`https://whois-api.domaininfo.app/api/v1/whois?domain=${domain}`);
    res.json(response.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.listen(PORT, () => {
  console.log(`✅ Cipher Backend running on port ${PORT}`);
});
