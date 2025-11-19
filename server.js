const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { Pool } = require("pg");
const path = require("path");
const cors = require("cors");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

// servir archivos estáticos del front
app.use(express.static(path.join(__dirname, "public")));

// Pool de conexión a RDS
const pool = new Pool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  port: process.env.DB_PORT ? parseInt(process.env.DB_PORT, 10) : 5432,
  ssl: { rejectUnauthorized: false } // para RDS
});

// ----------- RUTAS HTML (vistas separadas) -----------

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/registro", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "register.html"));
});

app.get("/login", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.get("/dashboard", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "dashboard.html"));
});

app.get("/apikey", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "apikey.html"));
});

// ----------- API JSON -----------

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", db: "connected" });
  } catch (err) {
    console.error("Error /api/health:", err);
    res.status(500).json({ status: "error", message: err.message });
  }
});

// Registro
app.post("/api/register", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ message: "email y password requeridos" });
  }

  try {
    const hash = await bcrypt.hash(password, 10);
    await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ($1, $2)",
      [email, hash]
    );
    res.json({ message: "Usuario registrado" });
  } catch (err) {
    console.error("Error /api/register:", err);
    res.status(500).json({ message: err.message });
  }
});

// Login → genera token de sesión
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  const ip = req.ip;

  if (!email || !password) {
    return res.status(400).json({ message: "email y password requeridos" });
  }

  try {
    const r = await pool.query(
      "SELECT id, password_hash FROM users WHERE email = $1",
      [email]
    );

    if (r.rows.length === 0) {
      return res.status(401).json({ message: "Credenciales inválidas" });
    }

    const user = r.rows[0];
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      return res.status(401).json({ message: "Credenciales inválidas" });
    }

    const token = crypto.randomBytes(32).toString("hex");

    await pool.query(
      "INSERT INTO session_tokens (user_id, token, created_at, expires_at, last_ip) VALUES ($1, $2, now(), now() + interval '1 hour', $3)",
      [user.id, token, ip]
    );

    res.json({ message: "Login correcto", token });
  } catch (err) {
    console.error("Error /api/login:", err);
    res.status(500).json({ message: err.message });
  }
});

// Middleware: token de sesión
async function authSessionToken(req, res, next) {
  const auth = req.headers["authorization"];
  if (!auth || !auth.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Token requerido" });
  }
  const token = auth.split(" ")[1];

  try {
    const r = await pool.query(
      `SELECT u.id, u.email
       FROM session_tokens st
       JOIN users u ON u.id = st.user_id
       WHERE st.token = $1
         AND st.expires_at > now()`,
      [token]
    );

    if (r.rows.length === 0) {
      return res.status(401).json({ message: "Token inválido o expirado" });
    }

    req.user = r.rows[0];
    next();
  } catch (err) {
    console.error("Error authSessionToken:", err);
    res.status(500).json({ message: err.message });
  }
}

// Perfil / dashboard protegido
app.get("/api/profile", authSessionToken, (req, res) => {
  res.json({
    message: "Perfil protegido",
    user: req.user
  });
});

// Generar API key demo
app.get("/api/generate-apikey", async (req, res) => {
  try {
    const rawKey = crypto.randomBytes(16).toString("hex");
    const hash = await bcrypt.hash(rawKey, 10);

    await pool.query(
      "INSERT INTO api_keys (name, key_hash, active) VALUES ($1, $2, true)",
      ["demo-key", hash]
    );

    res.json({
      message: "API key generada. Esta es la única vez que se muestra en texto plano.",
      apiKey: rawKey
    });
  } catch (err) {
    console.error("Error /api/generate-apikey:", err);
    res.status(500).json({ message: err.message });
  }
});

// Middleware API key
async function authApiKey(req, res, next) {
  const key = req.headers["x-api-key"];
  const clientIp = req.ip;

  if (!key) {
    return res.status(401).json({ message: "API key requerida" });
  }

  try {
    const r = await pool.query(
      "SELECT id, key_hash, allowed_ip, active FROM api_keys WHERE active = true"
    );

    let valid = false;
    for (const row of r.rows) {
      if (row.allowed_ip && row.allowed_ip !== clientIp) continue;

      const match = await bcrypt.compare(key, row.key_hash);
      if (match) {
        valid = true;
        break;
      }
    }

    if (!valid) {
      return res.status(401).json({ message: "API key inválida" });
    }

    next();
  } catch (err) {
    console.error("Error authApiKey:", err);
    res.status(500).json({ message: err.message });
  }
}

// Endpoint protegido por API key
app.get("/api/apikey-data", authApiKey, (req, res) => {
  res.json({
    message: "Acceso con API key válido",
    data: [1, 2, 3, 4]
  });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log("Servidor escuchando en puerto", port);
});
