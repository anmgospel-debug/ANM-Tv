require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const storage = require("./r2Storage");

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "10mb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("localhost") ? false : { rejectUnauthorized: false }
});

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error("FATAL: JWT_SECRET missing in environment variables.");
  process.exit(1);
}

// Bootstrap Initial Super Admin Safely from ENV (Only if no admin exists)
async function ensureInitialAdmin() {
  try {
    const check = await pool.query("SELECT COUNT(*)::int AS count FROM admins");
    if (check.rows[0].count === 0 && process.env.BOOTSTRAP_ADMIN_EMAIL && process.env.BOOTSTRAP_ADMIN_PASSWORD) {
      const hash = await bcrypt.hash(process.env.BOOTSTRAP_ADMIN_PASSWORD, 12);
      await pool.query(
        "INSERT INTO admins (name, email, password_hash, role_id) VALUES ($1, $2, $3, 1)",
        ["Super Admin", process.env.BOOTSTRAP_ADMIN_EMAIL.toLowerCase(), hash]
      );
      console.log("Initial Super Admin created from ENV.");
    }
  } catch (err) {
    console.error("Admin bootstrap check error:", err.message);
  }
}
ensureInitialAdmin();

// Audit Log Helper
async function logActivity(req, action, module, targetId = null, details = {}) {
  try {
    await pool.query(
      `INSERT INTO admin_activity_logs (admin_id, action, module, target_id, details, ip_address, user_agent)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        req.admin?.id || null,
        action,
        module,
        targetId ? String(targetId) : null,
        JSON.stringify(details),
        req.ip,
        req.headers["user-agent"] || ""
      ]
    );
  } catch (e) {
    console.error("Audit log failed:", e.message);
  }
}

// JWT & Role Middleware
function requireAdmin(allowedRoles = []) {
  return async (req, res, next) => {
    try {
      const auth = req.headers.authorization || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
      if (!token) return res.status(401).json({ error: "Unauthorized" });

      const decoded = jwt.verify(token, JWT_SECRET);
      const result = await pool.query(
        `SELECT a.id, a.name, a.email, a.is_active, r.role_name
         FROM admins a JOIN admin_roles r ON a.role_id = r.id WHERE a.id = $1`,
        [decoded.id]
      );
      const admin = result.rows[0];
      if (!admin || !admin.is_active) return res.status(403).json({ error: "Access denied" });

      if (allowedRoles.length && admin.role_name !== "super_admin" && !allowedRoles.includes(admin.role_name)) {
        return res.status(403).json({ error: "Insufficient role permissions" });
      }
      req.admin = admin;
      next();
    } catch (err) {
      return res.status(401).json({ error: "Invalid or expired session" });
    }
  };
}

// ==========================================
// 1. ADMIN AUTHENTICATION & SECURITY
// ==========================================
app.post("/api/admin/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await pool.query(
      `SELECT a.*, r.role_name FROM admins a JOIN admin_roles r ON a.role_id = r.id WHERE a.email = $1`,
      [String(email || "").toLowerCase().trim()]
    );
    const admin = result.rows[0];
    if (!admin || !admin.is_active) return res.status(401).json({ error: "Invalid credentials" });

    const valid = await bcrypt.compare(String(password || ""), admin.password_hash);
    if (!valid) return res.status(401).json({ error: "Invalid credentials" });

    await pool.query("UPDATE admins SET last_login = NOW() WHERE id = $1", [admin.id]);
    const token = jwt.sign({ id: admin.id, role: admin.role_name }, JWT_SECRET, { expiresIn: "7d" });

    req.admin = admin;
    await logActivity(req, "LOGIN", "auth", admin.id, { email: admin.email });

    res.json({
      token,
      admin: { id: admin.id, name: admin.name, email: admin.email, role: admin.role_name }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/admin/change-password", requireAdmin(), async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters" });
    }
    const r = await pool.query("SELECT password_hash FROM admins WHERE id = $1", [req.admin.id]);
    const ok = await bcrypt.compare(String(oldPassword || ""), r.rows[0].password_hash);
    if (!ok) return res.status(400).json({ error: "Current password incorrect" });

    const hash = await bcrypt.hash(newPassword, 12);
    await pool.query("UPDATE admins SET password_hash = $1 WHERE id = $2", [hash, req.admin.id]);
    await logActivity(req, "CHANGE_PASSWORD", "auth", req.admin.id);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/admin/logs", requireAdmin(["super_admin"]), async (req, res) => {
  const r = await pool.query(
    `SELECT l.*, a.name AS admin_name, a.email AS admin_email
     FROM admin_activity_logs l LEFT JOIN admins a ON l.admin_id = a.id
     ORDER BY l.created_at DESC LIMIT 100`
  );
  res.json(r.rows);
});

// ==========================================
// 2. DASHBOARD REAL-TIME METRICS
// ==========================================
app.get("/api/admin/dashboard", requireAdmin(), async (req, res) => {
  try {
    const [
      moviesQ, showsQ, seriesQ, episodesQ, liveQ, usersQ,
      adsQ, uploadsQ, recentViewsQ
    ] = await Promise.all([
      pool.query(`SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status='published')::int AS published,
        COUNT(*) FILTER (WHERE status='draft')::int AS draft,
        COUNT(*) FILTER (WHERE status='processing')::int AS processing,
        COALESCE(SUM(views_count),0)::bigint AS views
        FROM movies`),
      pool.query("SELECT COUNT(*)::int AS total FROM tv_shows WHERE show_type='TV Show'"),
      pool.query("SELECT COUNT(*)::int AS total FROM tv_shows WHERE show_type='Web Series'"),
      pool.query("SELECT COUNT(*)::int AS total, COALESCE(SUM(views_count),0)::bigint AS views FROM episodes"),
      pool.query("SELECT COUNT(*)::int AS total, COALESCE(SUM(views_count),0)::bigint AS views FROM live_channels"),
      pool.query("SELECT COUNT(*)::int AS total FROM users"),
      pool.query(`SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE is_active=true)::int AS active,
        COALESCE(SUM(impressions_count),0)::bigint AS impressions,
        COALESCE(SUM(clicks_count),0)::bigint AS clicks
        FROM advertisements`),
      pool.query(`SELECT
        COUNT(*) FILTER (WHERE status='in_progress')::int AS pending,
        COUNT(*) FILTER (WHERE status='failed')::int AS failed
        FROM upload_sessions`),
      pool.query(`SELECT DATE(created_at) AS day, COUNT(*)::int AS impressions
        FROM ad_impressions WHERE created_at >= NOW() - INTERVAL '7 days'
        GROUP BY DATE(created_at) ORDER BY day ASC`)
    ]);

    const m = moviesQ.rows[0];
    const e = episodesQ.rows[0];
    const l = liveQ.rows[0];
    const ad = adsQ.rows[0];
    const up = uploadsQ.rows[0];

    res.json({
      totalMovies: m.total,
      totalTvShows: showsQ.rows[0].total,
      totalWebSeries: seriesQ.rows[0].total,
      totalEpisodes: e.total,
      totalLiveChannels: l.total,
      totalUsers: usersQ.rows[0].total,
      totalVideoViews: Number(m.views) + Number(e.views) + Number(l.views),
      totalAds: ad.total,
      activeAds: ad.active,
      totalAdImpressions: Number(ad.impressions),
      totalAdClicks: Number(ad.clicks),
      pendingUploads: up.pending,
      processingVideos: m.processing,
      failedUploads: up.failed,
      publishedContent: m.published,
      draftContent: m.draft,
      weeklyAdChart: recentViewsQ.rows
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 3. 10GB+ RESUMABLE MULTIPART UPLOAD API
// ==========================================
const ALLOWED_MIME_PREFIXES = ["video/", "image/", "audio/", "text/vtt", "application/x-subrip"];
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024; // 10 GB

app.post("/api/admin/upload/init", requireAdmin(["content_manager", "ad_manager"]), async (req, res) => {
  try {
    const { fileName, fileSize, contentType, folder, totalParts } = req.body;
    if (Number(fileSize) > MAX_UPLOAD_BYTES) {
      return res.status(400).json({ error: "Maximum file size is 10 GB" });
    }
    const validType = ALLOWED_MIME_PREFIXES.some(p => String(contentType || "").startsWith(p)) ||
      /\.(srt|vtt|mp4|mkv|webm|m3u8|jpg|jpeg|png|webp|mp3|aac)$/i.test(fileName);
    if (!validType) return res.status(400).json({ error: "Unsupported file format" });

    const init = await storage.initMultipartUpload(fileName, contentType, folder || "videos");
    const session = await pool.query(
      `INSERT INTO upload_sessions (upload_id, storage_key, file_name, file_size_bytes, total_parts, admin_id)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
      [init.uploadId, init.key, fileName, fileSize, totalParts || 1, req.admin.id]
    );

    res.json({ sessionId: session.rows[0].id, ...init });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/admin/upload/sign-part", requireAdmin(["content_manager", "ad_manager"]), async (req, res) => {
  try {
    const { key, uploadId, partNumber } = req.body;
    const url = await storage.getPartSignedUrl(key, uploadId, partNumber);
    res.json({ signedUrl: url });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/admin/upload/complete", requireAdmin(["content_manager", "ad_manager"]), async (req, res) => {
  try {
    const { sessionId, key, uploadId, parts, fileName, fileSize, fileType, mimeType, linkedContent } = req.body;
    const publicUrl = await storage.completeMultipartUpload(key, uploadId, parts);

    if (sessionId) {
      await pool.query(
        "UPDATE upload_sessions SET status='completed', completed_parts=$1, updated_at=NOW() WHERE id=$2",
        [JSON.stringify(parts), sessionId]
      );
    }

    const media = await pool.query(
      `INSERT INTO media_files (file_name, file_type, mime_type, file_size_bytes, storage_key, public_url, processing_status, linked_content, uploaded_by)
       VALUES ($1, $2, $3, $4, $5, $6, 'ready', $7, $8) RETURNING *`,
      [fileName, fileType || "video", mimeType || "video/mp4", fileSize || 0, key, publicUrl, linkedContent || "", req.admin.id]
    );

    await logActivity(req, "UPLOAD_COMPLETE", "media", media.rows[0].id, { fileName, fileSize });
    res.json({ publicUrl, media: media.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/admin/upload/abort", requireAdmin(["content_manager", "ad_manager"]), async (req, res) => {
  try {
    const { sessionId, key, uploadId } = req.body;
    await storage.abortMultipartUpload(key, uploadId);
    if (sessionId) {
      await pool.query("UPDATE upload_sessions SET status='aborted', updated_at=NOW() WHERE id=$1", [sessionId]);
    }
    res.json({ aborted: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 4. MOVIES CRUD (ADMIN)
// ==========================================
app.get("/api/admin/movies", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM movies ORDER BY created_at DESC");
  res.json(r.rows);
});

app.post("/api/admin/movies", requireAdmin(["content_manager"]), async (req, res) => {
  try {
    const m = req.body;
    const r = await pool.query(
      `INSERT INTO movies (
        title, original_title, short_description, full_description,
        poster_url, banner_url, thumbnail_url, trailer_url, teaser_url,
        video_url, hls_manifest_url, file_size_bytes, video_qualities,
        audio_tracks, subtitles, release_date, release_year, duration,
        language, country, genre, age_rating, director, producer,
        production_house, cast_crew, search_tags, status, scheduled_at,
        is_featured, is_trending, is_recommended, access_type, created_by
      ) VALUES (
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,
        $19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34
      ) RETURNING *`,
      [
        m.title, m.original_title || "", m.short_description || "", m.full_description || "",
        m.poster_url || "", m.banner_url || "", m.thumbnail_url || "", m.trailer_url || "", m.teaser_url || "",
        m.video_url, m.hls_manifest_url || "", m.file_size_bytes || 0,
        JSON.stringify(m.video_qualities || ["720p", "1080p"]),
        JSON.stringify(m.audio_tracks || []),
        JSON.stringify(m.subtitles || []),
        m.release_date || null, m.release_year || null, m.duration || "",
        m.language || "Hindi", m.country || "India", m.genre || "",
        m.age_rating || "U/A 13+", m.director || "", m.producer || "",
        m.production_house || "", m.cast_crew || "", m.search_tags || "",
        m.status || "draft", m.scheduled_at || null,
        !!m.is_featured, !!m.is_trending, !!m.is_recommended,
        m.access_type || "free", req.admin.id
      ]
    );
    await logActivity(req, "CREATE_MOVIE", "movies", r.rows[0].id, { title: m.title, status: m.status });
    res.json(r.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch("/api/admin/movies/:id", requireAdmin(["content_manager"]), async (req, res) => {
  try {
    const { status, is_featured, is_trending, access_type } = req.body;
    const r = await pool.query(
      `UPDATE movies SET
        status = COALESCE($1, status),
        is_featured = COALESCE($2, is_featured),
        is_trending = COALESCE($3, is_trending),
        access_type = COALESCE($4, access_type),
        updated_at = NOW()
       WHERE id = $5 RETURNING *`,
      [status, is_featured, is_trending, access_type, req.params.id]
    );
    await logActivity(req, "UPDATE_MOVIE", "movies", req.params.id, req.body);
    res.json(r.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete("/api/admin/movies/:id", requireAdmin(["content_manager"]), async (req, res) => {
  await pool.query("DELETE FROM movies WHERE id = $1", [req.params.id]);
  await logActivity(req, "DELETE_MOVIE", "movies", req.params.id);
  res.json({ deleted: true });
});

// ==========================================
// 5. TV SHOWS, SEASONS & EPISODES
// ==========================================
app.get("/api/admin/shows", requireAdmin(), async (req, res) => {
  const shows = await pool.query("SELECT * FROM tv_shows ORDER BY created_at DESC");
  const seasons = await pool.query("SELECT * FROM seasons ORDER BY season_number ASC");
  const episodes = await pool.query("SELECT * FROM episodes ORDER BY episode_number ASC");
  res.json({ shows: shows.rows, seasons: seasons.rows, episodes: episodes.rows });
});

app.post("/api/admin/shows", requireAdmin(["content_manager"]), async (req, res) => {
  const s = req.body;
  const r = await pool.query(
    `INSERT INTO tv_shows (show_type, name, poster_url, banner_url, description, genre, language, release_year, cast_crew, director, status, access_type)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
    [s.show_type || "Web Series", s.name, s.poster_url, s.banner_url, s.description, s.genre, s.language || "Hindi", s.release_year || null, s.cast_crew, s.director, s.status || "published", s.access_type || "free"]
  );
  await logActivity(req, "CREATE_SHOW", "shows", r.rows[0].id, { name: s.name });
  res.json(r.rows[0]);
});

app.post("/api/admin/seasons", requireAdmin(["content_manager"]), async (req, res) => {
  const sn = req.body;
  const r = await pool.query(
    `INSERT INTO seasons (show_id, season_number, season_name, poster_url, description)
     VALUES ($1,$2,$3,$4,$5) RETURNING *`,
    [sn.show_id, sn.season_number, sn.season_name, sn.poster_url, sn.description]
  );
  res.json(r.rows[0]);
});

app.post("/api/admin/episodes", requireAdmin(["content_manager"]), async (req, res) => {
  const ep = req.body;
  const r = await pool.query(
    `INSERT INTO episodes (show_id, season_id, episode_number, title, thumbnail_url, video_url, duration, description, audio_tracks, subtitles, release_date, status, scheduled_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
    [
      ep.show_id, ep.season_id, ep.episode_number, ep.title, ep.thumbnail_url,
      ep.video_url, ep.duration, ep.description,
      JSON.stringify(ep.audio_tracks || []), JSON.stringify(ep.subtitles || []),
      ep.release_date || null, ep.status || "published", ep.scheduled_at || null
    ]
  );
  await logActivity(req, "CREATE_EPISODE", "episodes", r.rows[0].id, { title: ep.title });
  res.json(r.rows[0]);
});

// ==========================================
// 6. LIVE TV CHANNELS
// ==========================================
app.get("/api/admin/live-tv", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM live_channels ORDER BY channel_number ASC, created_at DESC");
  res.json(r.rows);
});

app.post("/api/admin/live-tv", requireAdmin(["content_manager"]), async (req, res) => {
  const c = req.body;
  if (!/^https:\/\/.+\.(m3u8|mpd|mp4)/i.test(c.stream_url || "") && !/^https:\/\//i.test(c.stream_url || "")) {
    return res.status(400).json({ error: "Valid HTTPS HLS/M3U8 stream URL required" });
  }
  const r = await pool.query(
    `INSERT INTO live_channels (name, logo_url, banner_url, category, language, channel_number, stream_url, stream_status, description, is_published)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
    [c.name, c.logo_url, c.banner_url, c.category, c.language || "Hindi", c.channel_number || 1, c.stream_url, c.stream_status || "live", c.description, c.is_published !== false]
  );
  await logActivity(req, "CREATE_LIVE_TV", "live_tv", r.rows[0].id, { name: c.name });
  res.json(r.rows[0]);
});

app.delete("/api/admin/live-tv/:id", requireAdmin(["content_manager"]), async (req, res) => {
  await pool.query("DELETE FROM live_channels WHERE id = $1", [req.params.id]);
  res.json({ deleted: true });
});

// ==========================================
// 7. COMPLETE ADVERTISEMENT SYSTEM
// ==========================================
app.get("/api/admin/ads", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM advertisements ORDER BY priority DESC, created_at DESC");
  res.json(r.rows);
});

app.post("/api/admin/ads", requireAdmin(["ad_manager"]), async (req, res) => {
  const a = req.body;
  const r = await pool.query(
    `INSERT INTO advertisements (
      ad_name, advertiser_name, ad_placement, ad_format, video_url, image_url,
      thumbnail_url, description, click_url, duration_seconds, skippable,
      skip_after_seconds, midroll_interval_minutes, target_category, target_language,
      daily_frequency_limit, per_user_frequency_limit, total_impression_limit,
      priority, start_date, end_date, is_active
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22) RETURNING *`,
    [
      a.ad_name, a.advertiser_name || "", a.ad_placement, a.ad_format || "video",
      a.video_url || "", a.image_url || "", a.thumbnail_url || "", a.description || "",
      a.click_url || "", Number(a.duration_seconds || 15), a.skippable !== false,
      Number(a.skip_after_seconds || 5), Number(a.midroll_interval_minutes || 10),
      a.target_category || "All", a.target_language || "All",
      Number(a.daily_frequency_limit || 5), Number(a.per_user_frequency_limit || 3),
      Number(a.total_impression_limit || 0), Number(a.priority || 1),
      a.start_date || null, a.end_date || null, a.is_active !== false
    ]
  );
  await logActivity(req, "CREATE_AD", "ads", r.rows[0].id, { ad_name: a.ad_name, placement: a.ad_placement });
  res.json(r.rows[0]);
});

app.patch("/api/admin/ads/:id", requireAdmin(["ad_manager"]), async (req, res) => {
  const r = await pool.query(
    "UPDATE advertisements SET is_active = $1 WHERE id = $2 RETURNING *",
    [!!req.body.is_active, req.params.id]
  );
  await logActivity(req, "TOGGLE_AD", "ads", req.params.id, { is_active: req.body.is_active });
  res.json(r.rows[0]);
});

app.delete("/api/admin/ads/:id", requireAdmin(["ad_manager"]), async (req, res) => {
  await pool.query("DELETE FROM advertisements WHERE id = $1", [req.params.id]);
  res.json({ deleted: true });
});

// ==========================================
// 8. BANNERS, CATEGORIES, USERS, COMMENTS, NOTIFICATIONS, SETTINGS
// ==========================================
app.get("/api/admin/banners", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM banners ORDER BY display_order ASC, created_at DESC");
  res.json(r.rows);
});

app.post("/api/admin/banners", requireAdmin(["ad_manager", "content_manager"]), async (req, res) => {
  const b = req.body;
  const r = await pool.query(
    `INSERT INTO banners (title, banner_type, image_url, click_url, position, display_order, start_date, end_date, is_enabled)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
    [b.title, b.banner_type || "slider", b.image_url, b.click_url || "", b.position || "home_top", Number(b.display_order || 0), b.start_date || null, b.end_date || null, b.is_enabled !== false]
  );
  res.json(r.rows[0]);
});

app.get("/api/admin/categories", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM categories ORDER BY display_order ASC, name ASC");
  res.json(r.rows);
});

app.post("/api/admin/categories", requireAdmin(["content_manager"]), async (req, res) => {
  const c = req.body;
  const r = await pool.query(
    `INSERT INTO categories (name, image_url, description, display_order, is_enabled)
     VALUES ($1,$2,$3,$4,$5) RETURNING *`,
    [c.name, c.image_url || "", c.description || "", Number(c.display_order || 0), c.is_enabled !== false]
  );
  res.json(r.rows[0]);
});

app.get("/api/admin/users", requireAdmin(["moderator"]), async (req, res) => {
  const r = await pool.query("SELECT id, name, email, status, subscription_plan, last_active, created_at FROM users ORDER BY created_at DESC");
  res.json(r.rows);
});

app.patch("/api/admin/users/:id", requireAdmin(["moderator"]), async (req, res) => {
  const r = await pool.query("UPDATE users SET status = $1 WHERE id = $2 RETURNING id, status", [req.body.status, req.params.id]);
  await logActivity(req, "USER_STATUS", "users", req.params.id, { status: req.body.status });
  res.json(r.rows[0]);
});

app.get("/api/admin/comments", requireAdmin(["moderator"]), async (req, res) => {
  const r = await pool.query("SELECT * FROM comments ORDER BY created_at DESC LIMIT 200");
  res.json(r.rows);
});

app.patch("/api/admin/comments/:id", requireAdmin(["moderator"]), async (req, res) => {
  const r = await pool.query("UPDATE comments SET status = $1 WHERE id = $2 RETURNING *", [req.body.status, req.params.id]);
  res.json(r.rows[0]);
});

app.delete("/api/admin/comments/:id", requireAdmin(["moderator"]), async (req, res) => {
  await pool.query("DELETE FROM comments WHERE id = $1", [req.params.id]);
  res.json({ deleted: true });
});

app.get("/api/admin/notifications", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM notifications ORDER BY created_at DESC LIMIT 50");
  res.json(r.rows);
});

app.post("/api/admin/notifications", requireAdmin(["content_manager", "ad_manager"]), async (req, res) => {
  const n = req.body;
  const r = await pool.query(
    `INSERT INTO notifications (title, message, image_url, click_action, target_type, target_value, scheduled_at, sent_at, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,NOW(),'sent') RETURNING *`,
    [n.title, n.message, n.image_url || "", n.click_action || "", n.target_type || "all", n.target_value || "", n.scheduled_at || null]
  );
  await logActivity(req, "SEND_NOTIFICATION", "notifications", r.rows[0].id, { title: n.title });
  res.json(r.rows[0]);
});

app.get("/api/admin/media", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM media_files ORDER BY created_at DESC LIMIT 200");
  res.json(r.rows);
});

app.delete("/api/admin/media/:id", requireAdmin(["super_admin", "content_manager"]), async (req, res) => {
  const f = await pool.query("SELECT storage_key FROM media_files WHERE id = $1", [req.params.id]);
  if (f.rows[0]) {
    await storage.deleteStorageObject(f.rows[0].storage_key).catch(() => {});
    await pool.query("DELETE FROM media_files WHERE id = $1", [req.params.id]);
  }
  res.json({ deleted: true });
});

app.get("/api/admin/settings", requireAdmin(), async (req, res) => {
  const r = await pool.query("SELECT * FROM app_settings WHERE id = 1");
  res.json(r.rows[0]);
});

app.put("/api/admin/settings", requireAdmin(["super_admin"]), async (req, res) => {
  const s = req.body;
  const r = await pool.query(
    `UPDATE app_settings SET
      app_name=$1, app_logo=$2, app_description=$3, contact_email=$4,
      maintenance_mode=$5, registration_enabled=$6, ads_enabled=$7,
      app_open_ad_enabled=$8, comments_enabled=$9, likes_enabled=$10,
      privacy_policy=$11, terms_conditions=$12, app_version=$13,
      force_update=$14, updated_at=NOW()
     WHERE id=1 RETURNING *`,
    [
      s.app_name, s.app_logo, s.app_description, s.contact_email,
      !!s.maintenance_mode, !!s.registration_enabled, !!s.ads_enabled,
      !!s.app_open_ad_enabled, !!s.comments_enabled, !!s.likes_enabled,
      s.privacy_policy, s.terms_conditions, s.app_version, !!s.force_update
    ]
  );
  await logActivity(req, "UPDATE_SETTINGS", "settings", 1);
  res.json(r.rows[0]);
});

// ==========================================
// 9. USER PANEL LIVE SYNC API (PUBLIC ENDPOINTS)
// Connects directly with ANM TV User Panel
// ==========================================
app.get("/api/movies", async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, title, original_title, short_description AS description,
              poster_url AS poster, banner_url AS banner, video_url AS video,
              hls_manifest_url, video_qualities, audio_tracks, subtitles,
              release_year AS year, duration, language, genre,
              'Movie' AS type, is_featured AS featured, is_trending,
              access_type, views_count, likes_count, status
       FROM movies
       WHERE status = 'published' AND (scheduled_at IS NULL OR scheduled_at <= NOW())
       ORDER BY created_at DESC`
    );
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/user/bootstrap", async (req, res) => {
  try {
    const [settings, banners, categories, ads, liveTv, shows] = await Promise.all([
      pool.query("SELECT * FROM app_settings WHERE id = 1"),
      pool.query("SELECT * FROM banners WHERE is_enabled = true AND (end_date IS NULL OR end_date >= NOW()) ORDER BY display_order ASC"),
      pool.query("SELECT * FROM categories WHERE is_enabled = true ORDER BY display_order ASC"),
      pool.query("SELECT * FROM advertisements WHERE is_active = true AND (end_date IS NULL OR end_date >= NOW()) ORDER BY priority DESC"),
      pool.query("SELECT * FROM live_channels WHERE is_published = true ORDER BY channel_number ASC"),
      pool.query("SELECT * FROM tv_shows WHERE status = 'published' ORDER BY created_at DESC")
    ]);
    res.json({
      settings: settings.rows[0],
      banners: banners.rows,
      categories: categories.rows,
      ads: settings.rows[0]?.ads_enabled ? ads.rows : [],
      liveTv: liveTv.rows,
      shows: shows.rows
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Verified Ad Impression & Click Tracking
app.post("/api/ads/:id/impression", async (req, res) => {
  const { watchedSeconds, completed, skipped, userId } = req.body;
  if (Number(watchedSeconds || 0) < 1) return res.status(400).json({ error: "Unverified view" });

  await pool.query(
    `INSERT INTO ad_impressions (ad_id, user_id, watched_seconds, completed, skipped, verified)
     VALUES ($1, $2, $3, $4, $5, true)`,
    [req.params.id, userId || null, Number(watchedSeconds), !!completed, !!skipped]
  );
  await pool.query(
    `UPDATE advertisements SET
      impressions_count = impressions_count + 1,
      completed_views_count = completed_views_count + $1,
      skipped_views_count = skipped_views_count + $2,
      total_watch_seconds = total_watch_seconds + $3
     WHERE id = $4`,
    [completed ? 1 : 0, skipped ? 1 : 0, Number(watchedSeconds || 0), req.params.id]
  );
  res.json({ recorded: true });
});

app.post("/api/ads/:id/click", async (req, res) => {
  await pool.query("INSERT INTO ad_clicks (ad_id, user_id) VALUES ($1, $2)", [req.params.id, req.body.userId || null]);
  await pool.query("UPDATE advertisements SET clicks_count = clicks_count + 1 WHERE id = $1", [req.params.id]);
  res.json({ recorded: true });
});

// User Panel Likes & Comments Sync
app.get("/api/movies/:id/likes", async (req, res) => {
  const r = await pool.query("SELECT likes_count FROM movies WHERE id = $1", [req.params.id]);
  res.json({ count: r.rows[0]?.likes_count || 0 });
});

app.post("/api/movies/:id/like", async (req, res) => {
  const key = req.ip || "anon";
  const ins = await pool.query(
    "INSERT INTO likes (content_type, content_id, user_key) VALUES ('movie', $1, $2) ON CONFLICT DO NOTHING RETURNING id",
    [req.params.id, key]
  );
  if (ins.rows.length) {
    await pool.query("UPDATE movies SET likes_count = likes_count + 1 WHERE id = $1", [req.params.id]);
  }
  const r = await pool.query("SELECT likes_count FROM movies WHERE id = $1", [req.params.id]);
  res.json({ count: r.rows[0]?.likes_count || 0, liked: true });
});

app.get("/api/movies/:id/comments", async (req, res) => {
  const r = await pool.query(
    "SELECT id, user_name AS \"userName\", comment_text AS text, TO_CHAR(created_at, 'DD Mon YYYY') AS date FROM comments WHERE content_id = $1 AND status = 'approved' ORDER BY created_at DESC",
    [req.params.id]
  );
  res.json(r.rows);
});

app.post("/api/movies/:id/comments", async (req, res) => {
  const text = String(req.body.text || "").trim();
  if (!text) return res.status(400).json({ error: "Empty comment" });
  const r = await pool.query(
    "INSERT INTO comments (content_type, content_id, user_name, comment_text) VALUES ('movie', $1, $2, $3) RETURNING *",
    [req.params.id, req.body.userName || "ANM TV Viewer", text]
  );
  res.json(r.rows[0]);
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`ANM TV Backend running on port ${PORT}`));
