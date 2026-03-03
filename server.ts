import "dotenv/config";
import express from "express";
import { createServer as createViteServer } from "vite";
import { supabase } from "./supabase.ts";
import crypto from "crypto";
import { v4 as uuidv4 } from "uuid";
import path from "path";
import { fileURLToPath } from "url";
import axios from "axios";
import fs from "fs";
import archiver from "archiver";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SECRET_SALT = process.env.SECRET_SALT || "EHS_PT_NNI";

async function startServer() {
  const app = express();
  app.use(express.json());
  const PORT = 3000;

  // --- AUTH ROUTES ---
  app.post("/api/auth/login", async (req, res) => {
    const { id_karyawan, password } = req.body;
    const hash = crypto.createHash('sha256').update(password).digest('hex');
    
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('id_karyawan', id_karyawan)
      .eq('password_hash', hash)
      .single();
    
    if (error || !user) {
      return res.status(401).json({ error: "ID atau Password salah" });
    }
    
    if (user.status !== 'Active' && id_karyawan.toLowerCase() !== 'admin') {
      return res.status(403).json({ error: "Akun Anda masih dalam status Pending. Silakan hubungi Admin." });
    }
    
    res.json(user);
  });

  app.post("/api/auth/forgot-password", async (req, res) => {
    const { id_karyawan } = req.body;
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('id_karyawan', id_karyawan)
      .single();

    if (error || !user) return res.status(404).json({ error: "ID Karyawan tidak ditemukan" });
    
    await supabase
      .from('users')
      .update({ reset_status: 'Requested' })
      .eq('id_karyawan', id_karyawan);

    res.json({ success: true });
  });

  app.get("/api/auth/check-reset-status/:id", async (req, res) => {
    const { data: user, error } = await supabase
      .from('users')
      .select('reset_status')
      .eq('id_karyawan', req.params.id)
      .single();

    if (error || !user) return res.status(404).json({ error: "User not found" });
    res.json({ reset_status: user.reset_status });
  });

  app.post("/api/auth/reset-password", async (req, res) => {
    const { id_karyawan, new_password } = req.body;
    const { data: user, error } = await supabase
      .from('users')
      .select('reset_status')
      .eq('id_karyawan', id_karyawan)
      .single();
    
    if (error || !user || user.reset_status !== 'Approved') {
      return res.status(403).json({ error: "Permintaan reset belum disetujui oleh Admin" });
    }
    
    const hash = crypto.createHash('sha256').update(new_password).digest('hex');
    await supabase
      .from('users')
      .update({ password_hash: hash, reset_status: 'None' })
      .eq('id_karyawan', id_karyawan);
    
    res.json({ success: true });
  });

  app.post("/api/auth/register", async (req, res) => {
    const { id_karyawan, nama_lengkap, jabatan, password } = req.body;
    const hash = crypto.createHash('sha256').update(password).digest('hex');
    
    const { error } = await supabase
      .from('users')
      .insert([{ id_karyawan, nama_lengkap, jabatan, password_hash: hash, status: 'Pending' }]);

    if (error) {
      return res.status(400).json({ error: "ID Karyawan sudah terdaftar" });
    }
    res.json({ success: true });
  });

  // --- ADMIN ROUTES ---
  app.get("/api/admin/all-signatures", async (req, res) => {
    const { data: sigs, error } = await supabase
      .from('log_signatures')
      .select('*')
      .order('waktu_ttd', { ascending: false });

    if (error) return res.status(500).json({ error: error.message });
    res.json(sigs);
  });

  app.get("/api/admin/pending-users", async (req, res) => {
    const { data: users, error } = await supabase
      .from('users')
      .select('*')
      .eq('status', 'Pending');

    if (error) return res.status(500).json({ error: error.message });
    res.json(users);
  });

  app.get("/api/admin/reset-requests", async (req, res) => {
    const { data: users, error } = await supabase
      .from('users')
      .select('*')
      .eq('reset_status', 'Requested');

    if (error) return res.status(500).json({ error: error.message });
    res.json(users);
  });

  app.post("/api/admin/approve-user", async (req, res) => {
    const { id_karyawan } = req.body;
    await supabase
      .from('users')
      .update({ status: 'Active' })
      .eq('id_karyawan', id_karyawan);
    res.json({ success: true });
  });

  app.post("/api/admin/approve-reset", async (req, res) => {
    const { id_karyawan } = req.body;
    await supabase
      .from('users')
      .update({ reset_status: 'Approved' })
      .eq('id_karyawan', id_karyawan);
    res.json({ success: true });
  });

  // --- PROFILE ROUTES ---
  app.post("/api/profile/update", async (req, res) => {
    const { id_karyawan, nama_lengkap, jabatan, qr_logo } = req.body;
    await supabase
      .from('users')
      .update({ nama_lengkap, jabatan, qr_logo: qr_logo || null })
      .eq('id_karyawan', id_karyawan);
    res.json({ success: true });
  });

  const DEFAULT_LOGO_URL = "https://img.icons8.com/color/96/shield-check.png";

  app.get("/api/default-logo", (req, res) => {
    res.redirect(DEFAULT_LOGO_URL);
  });

  app.get("/api/user/:id/logo", (req, res) => {
    res.redirect('/api/default-logo');
  });

  app.post("/api/profile/change-password", async (req, res) => {
    const { id_karyawan, old_password, new_password } = req.body;
    
    const oldHash = crypto.createHash('sha256').update(old_password).digest('hex');
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('id_karyawan', id_karyawan)
      .eq('password_hash', oldHash)
      .single();
    
    if (error || !user) {
      return res.status(401).json({ error: "Password lama salah" });
    }
    
    const newHash = crypto.createHash('sha256').update(new_password).digest('hex');
    await supabase
      .from('users')
      .update({ password_hash: newHash })
      .eq('id_karyawan', id_karyawan);
    
    res.json({ success: true });
  });

  // --- SIGNATURE ROUTES ---
  app.post("/api/signatures/create", async (req, res) => {
    const { id_karyawan, password, jenis_dokumen, nomor_dokumen } = req.body;
    
    const passHash = crypto.createHash('sha256').update(password).digest('hex');
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('id_karyawan', id_karyawan)
      .eq('password_hash', passHash)
      .single();
    
    if (error || !user) {
      return res.status(401).json({ error: "Konfirmasi password gagal" });
    }

    const waktu_ttd = new Date().toISOString();
    const signature_id = uuidv4();
    
    const rawData = `${id_karyawan}${user.nama_lengkap}${jenis_dokumen}${nomor_dokumen}${waktu_ttd}${SECRET_SALT}`;
    const hash_code = crypto.createHash('sha256').update(rawData).digest('hex');
    
    const appUrl = (process.env.APP_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
    const verificationUrl = `${appUrl}/?verify=${hash_code}`;
    const qr_link = `https://quickchart.io/qr?text=${encodeURIComponent(verificationUrl)}&ecLevel=M&size=300`;

    await supabase
      .from('log_signatures')
      .insert([{
        signature_id,
        id_karyawan,
        nama_karyawan: user.nama_lengkap,
        jenis_dokumen,
        nomor_dokumen,
        waktu_ttd,
        hash_code,
        qr_link
      }]);

    res.json({ success: true, signature_id, hash_code, qr_link });
  });

  app.post("/api/admin/bulk-generate", async (req, res) => {
    const { id_karyawan, nama_dokumen, start_num, end_num, static_part } = req.body;
    
    if (id_karyawan.toLowerCase() !== 'admin') {
      return res.status(403).json({ error: "Unauthorized" });
    }

    const { data: user, error: userError } = await supabase
      .from('users')
      .select('*')
      .eq('id_karyawan', id_karyawan)
      .single();

    if (userError || !user) return res.status(404).json({ error: "User not found" });

    const start = parseInt(start_num);
    const end = parseInt(end_num);
    
    if (isNaN(start) || isNaN(end) || start > end) {
      return res.status(400).json({ error: "Range nomor tidak valid" });
    }

    if (end - start > 100) {
      return res.status(400).json({ error: "Maksimal 100 dokumen sekaligus" });
    }

    const padding = start_num.length;
    const appUrl = (process.env.APP_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
    const archive = archiver('zip', { zlib: { level: 9 } });
    res.attachment(`Bulk_QR_${Date.now()}.zip`);
    archive.pipe(res);

    try {
      for (let i = start; i <= end; i++) {
        const dynamicPart = i.toString().padStart(padding, '0');
        const nomor_dokumen = `${dynamicPart}${static_part}`;
        const waktu_ttd = new Date().toISOString();
        const signature_id = uuidv4();
        
        const rawData = `${id_karyawan}${user.nama_lengkap}${nama_dokumen}${nomor_dokumen}${waktu_ttd}${SECRET_SALT}`;
        const hash_code = crypto.createHash('sha256').update(rawData).digest('hex');
        
        const verificationUrl = `${appUrl}/?verify=${hash_code}`;
        const qr_link = `https://quickchart.io/qr?text=${encodeURIComponent(verificationUrl)}&ecLevel=M&size=300`;

        await supabase
          .from('log_signatures')
          .insert([{
            signature_id,
            id_karyawan,
            nama_karyawan: user.nama_lengkap,
            jenis_dokumen: nama_dokumen,
            nomor_dokumen,
            waktu_ttd,
            hash_code,
            qr_link
          }]);

        let response;
        const axiosConfig = { responseType: 'arraybuffer' as const, timeout: 15000 };
        try {
          const u = new URL(qr_link);
          response = await axios.get(u.origin + u.pathname, { ...axiosConfig, params: Object.fromEntries(u.searchParams) });
        } catch (e) {
          const u = new URL(qr_link);
          const text = u.searchParams.get('text') || '';
          const secondaryUrl = `https://api.qrserver.com/v1/create-qr-code/?data=${encodeURIComponent(text)}&size=300x300`;
          response = await axios.get(secondaryUrl, axiosConfig);
        }
        archive.append(Buffer.from(response.data), { name: `QR_${nomor_dokumen.replace(/[\/\\?%*:|"<>]/g, '_')}.png` });
      }
      
      await archive.finalize();
    } catch (error) {
      console.error("Bulk generate error:", error);
      if (!res.headersSent) {
        res.status(500).json({ error: "Gagal generate bulk QR" });
      }
    }
  });

  app.get("/api/proxy-qr", async (req, res) => {
    const { url, filename } = req.query;
    if (!url || typeof url !== 'string') return res.status(400).send("URL required");
    
    const downloadName = filename ? `${filename}.png` : 'qr-code.png';
    
    try {
      let response;
      const axiosConfig = { 
        responseType: 'arraybuffer' as const,
        timeout: 15000,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
      };

      try {
        const u = new URL(url);
        response = await axios.get(u.origin + u.pathname, {
          ...axiosConfig,
          params: Object.fromEntries(u.searchParams)
        });
      } catch (innerError: any) {
        const u = new URL(url);
        const text = u.searchParams.get('text') || '';
        const secondaryUrl = `https://api.qrserver.com/v1/create-qr-code/?data=${encodeURIComponent(text)}&size=300x300`;
        response = await axios.get(secondaryUrl, axiosConfig);
      }
      
      res.setHeader('Content-Type', 'image/png');
      res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);
      res.send(Buffer.from(response.data));
    } catch (e: any) {
      res.status(500).send("Failed to fetch QR");
    }
  });

  app.get("/api/signatures/user/:id", async (req, res) => {
    const { data: sigs, error } = await supabase
      .from('log_signatures')
      .select('*')
      .eq('id_karyawan', req.params.id)
      .order('waktu_ttd', { ascending: false });

    if (error) return res.status(500).json({ error: error.message });
    res.json(sigs);
  });

  app.delete("/api/signatures/:id", async (req, res) => {
    const { id_karyawan } = req.body;
    const { data: sig, error: findError } = await supabase
      .from('log_signatures')
      .select('*')
      .eq('signature_id', req.params.id)
      .single();
    
    if (findError || !sig) {
      return res.status(404).json({ error: "Data tidak ditemukan" });
    }
    
    if (sig.id_karyawan !== id_karyawan && id_karyawan.toLowerCase() !== 'admin') {
      return res.status(403).json({ error: "Anda tidak memiliki akses" });
    }

    await supabase
      .from('log_signatures')
      .delete()
      .eq('signature_id', req.params.id);

    res.json({ success: true });
  });

  // --- VERIFICATION ROUTE (PUBLIC) ---
  app.get("/api/verify/:hash", async (req, res) => {
    const { data: sig, error } = await supabase
      .from('log_signatures')
      .select('*, users(jabatan)')
      .eq('hash_code', req.params.hash)
      .single();

    if (error || !sig) {
      return res.json({ valid: false });
    }

    // Flatten the joined data
    const result = {
      ...sig,
      jabatan: (sig as any).users?.jabatan
    };

    res.json({ valid: true, data: result });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
    
    app.get("*", async (req, res, next) => {
      const url = req.originalUrl;
      try {
        const templatePath = path.resolve(__dirname, "index.html");
        let template = fs.readFileSync(templatePath, "utf-8");
        template = await vite.transformIndexHtml(url, template);
        res.status(200).set({ 'Content-Type': 'text/html' }).end(template);
      } catch (e) {
        vite.ssrFixStacktrace(e as Error);
        next(e);
      }
    });
  } else {
    const distPath = path.join(__dirname, "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
