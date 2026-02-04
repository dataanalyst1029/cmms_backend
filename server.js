import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import pg from "pg";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";
import multer from "multer";
import path from "path";
import fs from "fs";

dotenv.config();

const app = express();

app.use(
  cors({
    origin: true,
    credentials: true,
  })
);

app.use(express.json());
app.use(cookieParser());

app.use("/uploads", express.static(path.join(process.cwd(), "uploads")));

const uploadsDir = path.join(process.cwd(), "uploads");
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

function buildSafeFileName(originalName) {
  const fallback = `upload-${Date.now()}`;
  if (!originalName) return fallback;

  const ext = path.extname(originalName);
  const base = path.basename(originalName, ext);

  const safeBase = base.replace(/[^\w\- ]+/g, "").trim().replace(/\s+/g, "_") || "file";
  const safeExt = (ext || "").replace(/[^.\w]+/g, "").slice(0, 10);

  let candidate = `${safeBase}${safeExt}`;
  let i = 1;
  while (fs.existsSync(path.join(uploadsDir, candidate))) {
    candidate = `${safeBase}_${i}${safeExt}`;
    i += 1;
  }
  return candidate;
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadsDir),
  filename: (_req, file, cb) => {
    const safeName = buildSafeFileName(file.originalname);
    cb(null, safeName);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 500 * 1024 * 1024 },
});


const pool = new pg.Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
});

function getCookieOptions() {
  const isProd = process.env.NODE_ENV === "production";
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
    maxAge: 8 * 60 * 60 * 1000,
  };
}

// -----------------------------
// AUTH MIDDLEWARE
// -----------------------------
function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.token;
    if (!token) return res.status(401).json({ message: "Unauthorized" });

    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload;
    return next();
  } catch (_e) {
    return res.status(401).json({ message: "Unauthorized" });
  }
}

function requireAdmin(req, res, next) {
  const role = req.user?.role_code;
  if (role === "admin" || role === "super_admin") return next();
  return res.status(403).json({ message: "Forbidden" });
}

// -----------------------------
// HEALTH
// -----------------------------
app.get("/", async (_req, res) => {
  const r = await pool.query("SELECT NOW() as now");
  res.json({ ok: true, now: r.rows[0].now });
});

// -----------------------------
// AUTH ROUTES
// -----------------------------
app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body ?? {};
    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required" });
    }

    const result = await pool.query(
      `
      SELECT 
        u.id,
        u.email,
        u.password_hash,
        u.status,
        u.branch_id,
        r.id   AS role_id,
        r.code AS role_code,
        r.name AS role_name
      FROM public.users u
      JOIN public.roles r ON r.id = u.role_id
      WHERE lower(u.email) = lower($1)
      LIMIT 1
      `,
      [email]
    );

    if (result.rowCount === 0) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const user = result.rows[0];

    if (user.status !== "active") {
      return res.status(403).json({ message: "User account is not active" });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    await pool.query(
      `
      UPDATE public.users
      SET last_login_at = NOW(),
          failed_login_count = 0,
          updated_at = NOW(),
          updated_by = $2
      WHERE id = $1
      `,
      [user.id, String(user.id)]
    );

    const canAccessDashboard =
      user.role_code === "admin" || user.role_code === "super_admin";

    const token = jwt.sign(
      {
        sub: user.id,
        role_id: user.role_id,
        role_code: user.role_code,
        branch_id: user.branch_id ?? null,
      },
      process.env.JWT_SECRET,
      { expiresIn: "8h" }
    );

    res.cookie("token", token, getCookieOptions());

    return res.json({
      ok: true,
      can_access_dashboard: canAccessDashboard,
      user: {
        id: user.id,
        email: user.email,
        role_id: user.role_id,
        role_code: user.role_code,
        role_name: user.role_name,
        branch_id: user.branch_id ?? null,
      },
    });

  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/auth/me", async (req, res) => {
  try {
    const token = req.cookies?.token;
    if (!token) return res.status(401).json({ ok: false });

    const payload = jwt.verify(token, process.env.JWT_SECRET);
    return res.json({ ok: true, session: payload });
  } catch (_err) {
    return res.status(401).json({ ok: false });
  }
});

app.post("/auth/logout", (_req, res) => {
  const isProd = process.env.NODE_ENV === "production";
  res.clearCookie("token", {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
  });
  return res.json({ ok: true });
});

// -----------------------------
// ROLES
// -----------------------------
app.get("/roles", requireAuth, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT id, code, name
      FROM public.roles
      ORDER BY name ASC
    `);
    return res.json(r.rows);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/users", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT
        id,
        email,
        full_name,
        phone,
        role_id,
        status,
        branch_id,
        failed_login_count,
        last_login_at,
        password_changed_at,
        created_at,
        updated_at,
        created_by,
        updated_by
      FROM public.users
      ORDER BY updated_at DESC
    `);
    return res.json(r.rows);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/users", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { email, full_name, phone, role_id, status, branch_id, password, created_by } = req.body ?? {};

    if (!email || !full_name || !role_id || !status) {
      return res
        .status(400)
        .json({ message: "email, full_name, role_id, status are required" });
    }
    if (!password) {
      return res.status(400).json({ message: "password is required" });
    }

    const exists = await pool.query(
      `SELECT 1 FROM public.users WHERE lower(email) = lower($1) LIMIT 1`,
      [email]
    );
    if (exists.rowCount > 0) {
      return res.status(409).json({ message: "Email already exists" });
    }

    const password_hash = await bcrypt.hash(password, 10);

    const r = await pool.query(
      `
      INSERT INTO public.users
        (email, full_name, phone, password_hash, role_id, status, branch_id, created_by)
      VALUES
        ($1, $2, $3, $4, $5, $6, $7, $8)
      RETURNING
        id,
        email,
        full_name,
        phone,
        role_id,
        status,
        branch_id,
        failed_login_count,
        last_login_at,
        password_changed_at,
        created_at,
        updated_at,
        created_by,
        updated_by
      `,
      [
        email,
        full_name,
        phone ?? null,
        password_hash,
        role_id,
        status,
        branch_id ?? null,
        String(req.user.sub),
      ]
    );


    return res.status(201).json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/users/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { email, full_name, phone, role_id, status, branch_id, password } = req.body ?? {};

    if (!email || !full_name || !role_id || !status) {
      return res.status(400).json({ message: "email, full_name, role_id, status are required" });
    }

    const exists = await pool.query(
      `SELECT 1 FROM public.users WHERE lower(email) = lower($1) AND id <> $2 LIMIT 1`,
      [email, id]
    );
    if (exists.rowCount > 0) return res.status(409).json({ message: "Email already exists" });

    const updatedBy = String(req.user.sub);

    if (password && String(password).trim()) {
      const password_hash = await bcrypt.hash(password, 10);

      const r = await pool.query(
        `
        UPDATE public.users
        SET email = $1,
            full_name = $2,
            phone = $3,
            role_id = $4,
            status = $5,
            branch_id = $6,
            password_hash = $7,
            password_changed_at = NOW(),
            updated_at = NOW(),
            updated_by = $8
        WHERE id = $9
        RETURNING
          id,
          email,
          full_name,
          phone,
          role_id,
          status,
          branch_id,
          failed_login_count,
          last_login_at,
          password_changed_at,
          created_at,
          updated_at,
          created_by,
          updated_by
        `,
        [
          email,
          full_name,
          phone ?? null,
          role_id,
          status,
          branch_id ?? null,
          password_hash,
          updatedBy,
          id,
        ]
      );

      if (r.rowCount === 0) return res.status(404).json({ message: "User not found" });
      return res.json(r.rows[0]);
    }

    const r = await pool.query(
      `
      UPDATE public.users
      SET email = $1,
          full_name = $2,
          phone = $3,
          role_id = $4,
          status = $5,
          branch_id = $6,
          updated_at = NOW(),
          updated_by = $7
      WHERE id = $8
      RETURNING
        id,
        email,
        full_name,
        phone,
        role_id,
        status,
        branch_id,
        failed_login_count,
        last_login_at,
        password_changed_at,
        created_at,
        updated_at,
        created_by,
        updated_by
      `,
      [email, full_name, phone ?? null, role_id, status, branch_id ?? null, updatedBy, id]
    );

    if (r.rowCount === 0) return res.status(404).json({ message: "User not found" });
    return res.json(r.rows[0]);
  } catch (err) {
    console.error("PUT /users/:id error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});


app.delete("/users/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const r = await pool.query(`DELETE FROM public.users WHERE id = $1`, [id]);
    if (r.rowCount === 0) return res.status(404).json({ message: "User not found" });

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

// -----------------------------
// BRANCHES CRUD (protected)
// -----------------------------

app.get("/branches", requireAuth, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT id, code, name, address, is_active, created_at, updated_at
      FROM public.branches
      ORDER BY created_at ASC
    `);
    return res.json(r.rows);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/branches", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { code, name, address, is_active } = req.body ?? {};

    if (!code || !name) {
      return res.status(400).json({ message: "Code and name are required" });
    }

    const exists = await pool.query(
      `SELECT 1 FROM public.branches WHERE lower(code) = lower($1) LIMIT 1`,
      [code]
    );
    if (exists.rowCount > 0) {
      return res.status(409).json({ message: "Branch code already exists" });
    }

    const r = await pool.query(
      `
      INSERT INTO public.branches (code, name, address, is_active)
      VALUES ($1, $2, $3, $4)
      RETURNING id, code, name, address, is_active, created_at, updated_at
      `,
      [code, name, address ?? "", is_active ?? true]
    );

    return res.status(201).json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/branches/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { code, name, address, is_active } = req.body ?? {};

    if (!code || !name) {
      return res.status(400).json({ message: "Code and name are required" });
    }

    const exists = await pool.query(
      `SELECT 1 FROM public.branches WHERE lower(code) = lower($1) AND id <> $2 LIMIT 1`,
      [code, id]
    );
    if (exists.rowCount > 0) {
      return res.status(409).json({ message: "Branch code already exists" });
    }

    const r = await pool.query(
      `
      UPDATE public.branches
      SET code = $1,
          name = $2,
          address = $3,
          is_active = $4,
          updated_at = NOW()
      WHERE id = $5
      RETURNING id, code, name, address, is_active, created_at, updated_at
      `,
      [code, name, address ?? "", is_active ?? true, id]
    );

    if (r.rowCount === 0) return res.status(404).json({ message: "Branch not found" });
    return res.json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.delete("/branches/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const r = await pool.query(`DELETE FROM public.branches WHERE id = $1`, [id]);
    if (r.rowCount === 0) return res.status(404).json({ message: "Branch not found" });

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/monitor-items", requireAuth, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT id, title, notes, severity, status, last_seen_at, playback_ok, created_at, updated_at
      FROM public.monitor_items
      ORDER BY created_at ASC
    `);
    return res.json(r.rows);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/monitor-health/:monitor_item_id", async (req, res) => {
  try {
    const { monitor_item_id } = req.params;
    const { playback_ok = true } = req.body ?? {};

    const r = await pool.query(
      `
      UPDATE public.monitor_items
      SET last_seen_at = NOW(), playback_ok = $1, updated_at = NOW()
      WHERE id = $2
      RETURNING id
      `,
      [!!playback_ok, monitor_item_id]
    );
    if (r.rowCount === 0) return res.status(404).json({ message: "Monitor item not found" });

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/monitor-items", requireAuth, async (req, res) => {
  try {
    const { title, notes, severity, status } = req.body ?? {};

    if (!title || !String(title).trim()) {
      return res.status(400).json({ message: "title is required" });
    }
    if (!severity || !status) {
      return res.status(400).json({ message: "severity and status are required" });
    }

    const allowedSeverity = new Set(["low", "medium", "high", "critical"]);
    const sevNorm = String(severity).trim().toLowerCase();
    if (!allowedSeverity.has(sevNorm)) {
      return res.status(400).json({ message: "severity must be one of: low, medium, high, critical" });
    }

    const r = await pool.query(
      `
      INSERT INTO public.monitor_items (title, notes, severity, status)
      VALUES ($1, $2, $3, $4)
      RETURNING id, title, notes, severity, status, created_at, updated_at
      `,
      [String(title).trim(), notes ?? "", sevNorm, String(status)]
    );

    return res.status(201).json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/monitor-items/:id", requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { title, notes, severity, status } = req.body ?? {};

    if (!title || !String(title).trim()) {
      return res.status(400).json({ message: "title is required" });
    }
    if (!severity || !status) {
      return res.status(400).json({ message: "severity and status are required" });
    }

    const allowedSeverity = new Set(["low", "medium", "high", "critical"]);
    const sevNorm = String(severity).trim().toLowerCase();
    if (!allowedSeverity.has(sevNorm)) {
      return res.status(400).json({ message: "severity must be one of: low, medium, high, critical" });
    }

    const r = await pool.query(
      `
      UPDATE public.monitor_items
      SET title = $1,
          notes = $2,
          severity = $3,
          status = $4,
          updated_at = NOW()
      WHERE id = $5
      RETURNING id, title, notes, severity, status, created_at, updated_at
      `,
      [String(title).trim(), notes ?? "", sevNorm, String(status), id]
    );

    if (r.rowCount === 0) return res.status(404).json({ message: "Monitor item not found" });
    return res.json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.delete("/monitor-items/:id", requireAuth, async (req, res) => {
  try {
    const { id } = req.params;

    const r = await pool.query(`DELETE FROM public.monitor_items WHERE id = $1`, [id]);
    if (r.rowCount === 0) return res.status(404).json({ message: "Monitor item not found" });

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/menu-assets", requireAuth, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT id, file_name, file_type, created_at, updated_at
      FROM public.menu_assets
      ORDER BY created_at DESC
    `);
    return res.json(r.rows);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/menu-assets", requireAuth, requireAdmin, upload.single("file"), async (req, res) => {
  try {
    const file = req.file;
    const { file_type } = req.body ?? {};

    if (!file) return res.status(400).json({ message: "file is required" });
    if (file_type !== "image" && file_type !== "video") {
      try { fs.unlinkSync(file.path); } catch {}
      return res.status(400).json({ message: "file_type must be 'image' or 'video'" });
    }

    const r = await pool.query(
      `
      INSERT INTO public.menu_assets (file_name, file_type)
      VALUES ($1, $2)
      RETURNING id, file_name, file_type, created_at, updated_at
      `,
      [file.filename, file_type]
    );

    return res.status(201).json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.delete("/menu-assets/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const inUse = await pool.query(
      `SELECT COUNT(*)::int AS cnt FROM public.monitor_layout_items WHERE asset_id = $1`,
      [id]
    );
    if (inUse.rows[0].cnt > 0) {
      return res.status(409).json({
        ok: false,
        message: "Cannot delete asset: it is assigned to one or more monitor layouts. Clear assignments first.",
        in_use_count: inUse.rows[0].cnt,
      });
    }

    const found = await pool.query(
      `SELECT file_name FROM public.menu_assets WHERE id = $1 LIMIT 1`,
      [id]
    );
    if (found.rowCount === 0) return res.status(404).json({ message: "Asset not found" });

    const file_name = found.rows[0].file_name;

    const r = await pool.query(`DELETE FROM public.menu_assets WHERE id = $1`, [id]);
    if (r.rowCount === 0) return res.status(404).json({ message: "Asset not found" });

    const fullPath = path.join(uploadsDir, file_name);
    fs.unlink(fullPath, () => {});

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.use((err, _req, res, _next) => {
  if (err?.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ message: "File too large. Please upload a smaller file." });
  }
  return res.status(500).json({ message: err?.message || "Server error" });
});

app.get("/monitor-layout-items", requireAuth, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT monitor_item_id, asset_id
      FROM public.monitor_layout_items
    `);

    const map = {};
    for (const row of r.rows) map[row.monitor_item_id] = row.asset_id;

    return res.json(map);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/monitor-layout-items/:monitor_item_id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { monitor_item_id } = req.params;
    const { asset_id } = req.body ?? {};

    if (!asset_id) return res.status(400).json({ message: "asset_id is required" });

    const m = await pool.query(`SELECT 1 FROM public.monitor_items WHERE id = $1 LIMIT 1`, [monitor_item_id]);
    if (m.rowCount === 0) return res.status(404).json({ message: "Monitor item not found" });

    const a = await pool.query(`SELECT 1 FROM public.menu_assets WHERE id = $1 LIMIT 1`, [asset_id]);
    if (a.rowCount === 0) return res.status(404).json({ message: "Asset not found" });

    await pool.query(
      `
      INSERT INTO public.monitor_layout_items (monitor_item_id, asset_id)
      VALUES ($1, $2)
      ON CONFLICT (monitor_item_id)
      DO UPDATE SET asset_id = EXCLUDED.asset_id, updated_at = NOW()
      `,
      [monitor_item_id, asset_id]
    );

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.delete("/monitor-layout-items/:monitor_item_id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { monitor_item_id } = req.params;
    await pool.query(`DELETE FROM public.monitor_layout_items WHERE monitor_item_id = $1`, [monitor_item_id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

async function ensureGlobalSettingsRow() {
  const r = await pool.query(
    `SELECT id, default_layout_id, created_at, updated_at
     FROM public.global_settings
     ORDER BY created_at ASC
     LIMIT 1`
  );

  if (r.rowCount > 0) return r.rows[0];

  const created = await pool.query(
    `INSERT INTO public.global_settings (default_layout_id)
     VALUES (NULL)
     RETURNING id, default_layout_id, created_at, updated_at`
  );
  return created.rows[0];
}

app.get("/global-settings", requireAuth, async (_req, res) => {
  try {
    const row = await ensureGlobalSettingsRow();
    return res.json(row);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/global-settings", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { default_layout_id } = req.body ?? {};

    const row = await ensureGlobalSettingsRow();

    if (default_layout_id === null || default_layout_id === undefined || default_layout_id === "") {
      const r = await pool.query(
        `UPDATE public.global_settings
         SET default_layout_id = NULL, updated_at = NOW()
         WHERE id = $1
         RETURNING id, default_layout_id, created_at, updated_at`,
        [row.id]
      );
      return res.json(r.rows[0]);
    }

    const exists = await pool.query(
      `SELECT 1 FROM public.monitor_items WHERE id = $1 LIMIT 1`,
      [default_layout_id]
    );
    if (exists.rowCount === 0) {
      return res.status(404).json({ message: "default_layout_id not found in monitor_items" });
    }

    const r = await pool.query(
      `UPDATE public.global_settings
       SET default_layout_id = $1, updated_at = NOW()
       WHERE id = $2
       RETURNING id, default_layout_id, created_at, updated_at`,
      [default_layout_id, row.id]
    );

    return res.json(r.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

// =====================================================
// BRANCH LAYOUTS (for BranchLayoutPage)
// =====================================================

app.get("/branch-layouts", requireAuth, async (_req, res) => {
  try {
    const gs = await ensureGlobalSettingsRow();

    const r = await pool.query(
      `
      SELECT
        b.id,
        b.code,
        b.name,
        b.address,
        b.is_active,
        bl.layout_id AS override_layout_id,
        COALESCE(bl.layout_id, $1::uuid) AS effective_layout_id
      FROM public.branches b
      LEFT JOIN public.branch_layouts bl
        ON bl.branch_id = b.id
      ORDER BY b.name ASC
      `,
      [gs.default_layout_id]
    );

    return res.json({
      global_default_layout_id: gs.default_layout_id,
      branches: r.rows,
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/branch-layouts/:branch_id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { branch_id } = req.params;
    const { is_custom, layout_id } = req.body ?? {};

    const b = await pool.query(`SELECT 1 FROM public.branches WHERE id = $1 LIMIT 1`, [branch_id]);
    if (b.rowCount === 0) return res.status(404).json({ message: "Branch not found" });

    if (layout_id) {
      const l = await pool.query(`SELECT 1 FROM public.monitor_items WHERE id = $1 LIMIT 1`, [layout_id]);
      if (l.rowCount === 0) return res.status(404).json({ message: "layout_id not found in monitor_items" });

      await pool.query(
        `
        INSERT INTO public.branch_layouts (branch_id, layout_id)
        VALUES ($1, $2)
        ON CONFLICT (branch_id)
        DO UPDATE SET layout_id = EXCLUDED.layout_id, updated_at = NOW()
        `,
        [branch_id, layout_id]
      );

      return res.json({ ok: true, is_custom: true });
    }

    if (typeof is_custom !== "boolean") {
      return res.status(400).json({ message: "is_custom (boolean) or layout_id is required" });
    }

    if (is_custom === false) {
      await pool.query(`DELETE FROM public.branch_layouts WHERE branch_id = $1`, [branch_id]);
      return res.json({ ok: true, is_custom: false });
    }

    const gs = await ensureGlobalSettingsRow();
    if (!gs.default_layout_id) {
      return res.status(400).json({ message: "Global default layout is not set" });
    }

    await pool.query(
      `
      INSERT INTO public.branch_layouts (branch_id, layout_id)
      VALUES ($1, $2)
      ON CONFLICT (branch_id)
      DO UPDATE SET layout_id = EXCLUDED.layout_id, updated_at = NOW()
      `,
      [branch_id, gs.default_layout_id]
    );

    return res.json({ ok: true, is_custom: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});


app.delete("/branch-layouts/:branch_id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { branch_id } = req.params;

    await pool.query(`DELETE FROM public.branch_layouts WHERE branch_id = $1`, [branch_id]);

    return res.json({ ok: true, branch_id });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/branch-layouts/:branch_id/effective", requireAuth, async (req, res) => {
  try {
    const { branch_id } = req.params;
    const gs = await ensureGlobalSettingsRow();

    const r = await pool.query(
      `
      SELECT bl.layout_id AS override_layout_id
      FROM public.branch_layouts bl
      WHERE bl.branch_id = $1
      LIMIT 1
      `,
      [branch_id]
    );

    const override_layout_id = r.rowCount ? r.rows[0].override_layout_id : null;
    const effective_layout_id = override_layout_id ?? gs.default_layout_id;

    return res.json({
      branch_id,
      global_default_layout_id: gs.default_layout_id,
      override_layout_id,
      effective_layout_id,
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/branch-layouts/:branch_id/items", requireAuth, async (req, res) => {
  try {
    const { branch_id } = req.params;

    const b = await pool.query(
      `SELECT 1 FROM public.branches WHERE id = $1 LIMIT 1`,
      [branch_id]
    );
    if (b.rowCount === 0) return res.status(404).json({ message: "Branch not found" });

    const r = await pool.query(
      `
      SELECT
        mi.id AS monitor_item_id,

        -- choose branch override if exists else default
        COALESCE(bli.asset_id, mli.asset_id) AS asset_id,

        ma.file_type AS asset_type,
        CASE
          WHEN ma.file_name IS NULL THEN NULL
          ELSE CONCAT('/uploads/', ma.file_name)
        END AS asset_url,

        -- helpful flag: is this monitor using branch override?
        (bli.asset_id IS NOT NULL) AS is_branch_override
      FROM public.monitor_items mi

      LEFT JOIN public.monitor_layout_items mli
        ON mli.monitor_item_id = mi.id

      LEFT JOIN public.branch_layout_items bli
        ON bli.monitor_item_id = mi.id
       AND bli.branch_id = $1

      LEFT JOIN public.menu_assets ma
        ON ma.id = COALESCE(bli.asset_id, mli.asset_id)

      ORDER BY mi.created_at ASC
      `,
      [branch_id]
    );

    const items = r.rows
      .map((x) => ({
        monitor_item_id: x.monitor_item_id,
        asset_id: x.asset_id,
        asset_type: x.asset_type,
        asset_url: x.asset_url,
      }));

    const is_custom = r.rows.some((x) => x.is_branch_override);

    return res.json({ is_custom, items });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.put("/branch-layouts/:branch_id/items/:monitor_item_id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { branch_id, monitor_item_id } = req.params;
    const { asset_id } = req.body ?? {};
    if (!asset_id) return res.status(400).json({ message: "asset_id is required" });

    const userId = req.user?.sub;

    await pool.query(
      `
      INSERT INTO public.branch_layout_items (branch_id, monitor_item_id, asset_id, created_by, updated_by)
      VALUES ($1, $2, $3, $4, $4)
      ON CONFLICT (branch_id, monitor_item_id)
      DO UPDATE SET
        asset_id = EXCLUDED.asset_id,
        updated_at = NOW(),
        updated_by = EXCLUDED.updated_by
      `,
      [branch_id, monitor_item_id, asset_id, String(userId)]
    );

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});


app.delete("/branch-layouts/:branch_id/items/:monitor_item_id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { branch_id, monitor_item_id } = req.params;

    await pool.query(
      `DELETE FROM public.branch_layout_items WHERE branch_id = $1 AND monitor_item_id = $2`,
      [branch_id, monitor_item_id]
    );

    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});



// -----------------------------
// START SERVER
// -----------------------------
const port = Number(process.env.PORT || 5000);
app.listen(port, () => console.log(`API running on http://localhost:${port}`));
