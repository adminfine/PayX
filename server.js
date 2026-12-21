import express from "express";
import cors from "cors";
import admin from "firebase-admin";
import { ethers } from "ethers";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// =====================================================
// Firebase Admin Initialization (Safe Env Parsing)
// =====================================================
function initFirebaseAdmin() {
  if (admin.apps.length) return admin.database();

  const rawServiceAccount = (process.env.FIREBASE_SERVICE_ACCOUNT || "").trim();
  if (!rawServiceAccount) {
    throw new Error("Missing FIREBASE_SERVICE_ACCOUNT environment variable");
  }

  const serviceAccount = JSON.parse(rawServiceAccount);
  if (typeof serviceAccount.private_key === "string") {
    serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, "\n");
  }

  const rawDbUrl = (process.env.FIREBASE_DB_URL || "").trim();
  const normalizedDbUrl = rawDbUrl
    .replace(/\/+$/, "")
    .replace(/(\.firebaseio\.com|\.firebasedatabase\.app)\/.+$/, "$1");

  if (!normalizedDbUrl) {
    throw new Error("Missing FIREBASE_DB_URL environment variable");
  }

  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
    databaseURL: normalizedDbUrl,
  });

  return admin.database();
}

const db = initFirebaseAdmin();

// =====================================================
// BSC (BEP-20) USDT & Admin Configuration
// =====================================================
const BSC_RPC_URL = process.env.BSC_RPC_URL || "https://bsc-dataseed.binance.org/";
const provider = new ethers.JsonRpcProvider(BSC_RPC_URL);
const USDT_BEP20_CONTRACT = "0x55d398326f99059fF775485246999027B3197955".toLowerCase();
const DEPOSIT_ADDRESS = (process.env.BEP20_DEPOSIT_ADDRESS || "").trim().toLowerCase();

const ADMIN_UIDS = new Set(
  (process.env.ADMIN_UIDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
);

const TRANSFER_IFACE = new ethers.Interface([
  "event Transfer(address indexed from, address indexed to, uint256 value)",
]);

async function adjustUserBalance(uid, delta) {
  const userRef = db.ref(`users/${uid}`);
  const result = await userRef.transaction((current) => {
    const data = current && typeof current === "object" ? current : {};
    const prevUsdt = Number(data.usdtBalance ?? data.balance ?? 0);
    const nextUsdt = prevUsdt + Number(delta);
    if (nextUsdt < 0) return; // Abort if insufficient balance
    return {
      ...data,
      usdtBalance: Number(nextUsdt.toFixed(6)),
      balance: Number(nextUsdt.toFixed(6)),
      updatedAt: admin.database.ServerValue.TIMESTAMP,
    };
  });
  return result;
}

// =====================================================
// Auth & Admin Middleware
// =====================================================
async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: "Missing Authorization token" });

  try {
    req.user = await admin.auth().verifyIdToken(token);
    next();
  } catch (err) {
    console.error("verifyIdToken failed:", err.message);
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

function requireAdmin(req, res, next) {
  if (!ADMIN_UIDS.has(req.user.uid)) {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
}

// =====================================================
// Status & Health Routes
// =====================================================
app.get("/", (_, res) => {
  res.json({
    service: "payx-p2p-backend",
    status: "running",
    routes: [
      "/health",
      "/api/crypto/verify-deposit",
      "/api/p2p/create-sell-order",
      "/api/p2p/release",
      "/api/p2p/cancel",
    ],
  });
});

app.get("/health", (_, res) => {
  res.json({ status: "ok", service: "payx-p2p-backend" });
});

// =====================================================
// 1. Verify BEP-20 USDT Deposit (txHash deduplication)
// =====================================================
app.post("/api/crypto/verify-deposit", requireAuth, async (req, res) => {
  const { txHash } = req.body || {};
  if (!txHash || !/^0x[a-fA-F0-9]{64}$/.test(txHash.trim())) {
    return res.status(400).json({ error: "Invalid BEP-20 transaction hash" });
  }
  if (!DEPOSIT_ADDRESS) {
    return res.status(500).json({ error: "BEP20_DEPOSIT_ADDRESS not configured on server" });
  }

  const normalizedHash = txHash.trim().toLowerCase();
  const txLockRef = db.ref(`processed_txs/${normalizedHash}`);

  try {
    const existing = await txLockRef.once("value");
    if (existing.exists()) {
      return res.status(409).json({ error: "Transaction already claimed" });
    }

    const receipt = await provider.getTransactionReceipt(normalizedHash);
    if (!receipt || receipt.status !== 1) {
      return res.status(400).json({ error: "Transaction not found or failed on BSC" });
    }

    let creditedAmount = 0;
    for (const log of receipt.logs || []) {
      if ((log.address || "").toLowerCase() !== USDT_BEP20_CONTRACT) continue;
      try {
        const parsed = TRANSFER_IFACE.parseLog(log);
        if (parsed && parsed.name === "Transfer") {
          const to = String(parsed.args.to || "").toLowerCase();
          if (to === DEPOSIT_ADDRESS) {
            creditedAmount += Number(ethers.formatUnits(parsed.args.value, 18));
          }
        }
      } catch {
        // Ignore non-matching logs
      }
    }

    if (creditedAmount <= 0) {
      return res.status(400).json({ error: "No USDT transfer to the Payx deposit address found" });
    }

    const lockResult = await txLockRef.transaction((current) => {
      if (current !== null) return;
      return {
        uid: req.user.uid,
        amount: creditedAmount,
        network: "BEP20",
        creditedAt: admin.database.ServerValue.TIMESTAMP,
      };
    });

    if (!lockResult.committed) {
      return res.status(409).json({ error: "Transaction already claimed" });
    }

    const balResult = await adjustUserBalance(req.user.uid, creditedAmount);
    if (!balResult.committed) {
      return res.status(500).json({ error: "Failed to credit user wallet balance" });
    }

    await db.ref(`transactions/${req.user.uid}`).push({
      type: "DEPOSIT_BEP20",
      asset: "USDT",
      amount: creditedAmount,
      txHash: normalizedHash,
      createdAt: admin.database.ServerValue.TIMESTAMP,
    });

    return res.json({ ok: true, creditedAmount });
  } catch (err) {
    console.error("verify-deposit error:", err);
    return res.status(500).json({ error: "Failed to verify deposit on BSC" });
  }
});

// =====================================================
// 2. Create P2P Sell Order (Atomically Locks Escrow)
// =====================================================
app.post("/api/p2p/create-sell-order", requireAuth, async (req, res) => {
  const { asset = "USDT", merchantId, merchantName, rate, cryptoAmount, paymentMethod } = req.body || {};
  const amount = Number(cryptoAmount);
  const unitRate = Number(rate);

  if (!Number.isFinite(amount) || amount <= 0 || !Number.isFinite(unitRate) || unitRate <= 0) {
    return res.status(400).json({ error: "Invalid order amount or rate" });
  }

  try {
    const balResult = await adjustUserBalance(req.user.uid, -amount);
    if (!balResult.committed) {
      return res.status(400).json({ error: "Insufficient USDT balance to lock escrow" });
    }

    const orderRef = db.ref("p2p_orders").push();
    const order = {
      uid: req.user.uid,
      side: "sell",
      asset,
      merchantId: merchantId || "platform",
      merchantName: merchantName || "Payx Merchant",
      rate: unitRate,
      cryptoAmount: amount,
      fiatAmount: Number((amount * unitRate).toFixed(2)),
      paymentMethod: paymentMethod || "UPI",
      status: "ESCROW_LOCKED",
      createdAt: admin.database.ServerValue.TIMESTAMP,
    };

    await orderRef.set(order);
    return res.json({ ok: true, orderId: orderRef.key, order });
  } catch (err) {
    console.error("create-sell-order error:", err);
    return res.status(500).json({ error: "Failed to create sell order" });
  }
});

// =====================================================
// 3. Release Escrow (Admin confirms payment arrived)
// =====================================================
app.post("/api/p2p/release", requireAuth, requireAdmin, async (req, res) => {
  const { orderId } = req.body || {};
  if (!orderId) return res.status(400).json({ error: "Missing orderId" });

  try {
    const orderRef = db.ref(`p2p_orders/${orderId}`);
    const snap = await orderRef.once("value");
    if (!snap.exists()) return res.status(404).json({ error: "Order not found" });

    const order = snap.val();
    if (!["ESCROW_LOCKED", "PAID_PENDING_RELEASE"].includes(order.status)) {
      return res.status(400).json({ error: `Cannot release order in status: ${order.status}` });
    }

    if (order.side === "buy") {
      await adjustUserBalance(order.uid, Number(order.cryptoAmount || 0));
    }

    await orderRef.update({
      status: "COMPLETED",
      completedAt: admin.database.ServerValue.TIMESTAMP,
      resolvedBy: req.user.uid,
    });

    await db.ref(`transactions/${order.uid}`).push({
      type: order.side === "buy" ? "P2P_BUY_RELEASE" : "P2P_SELL_COMPLETED",
      asset: order.asset,
      amount: Number(order.cryptoAmount || 0),
      orderId,
      createdAt: admin.database.ServerValue.TIMESTAMP,
    });

    return res.json({ ok: true, status: "COMPLETED" });
  } catch (err) {
    console.error("release error:", err);
    return res.status(500).json({ error: "Failed to release order" });
  }
});

// =====================================================
// 4. Cancel Order & Refund Escrow (Owner or Admin)
// =====================================================
app.post("/api/p2p/cancel", requireAuth, async (req, res) => {
  const { orderId } = req.body || {};
  if (!orderId) return res.status(400).json({ error: "Missing orderId" });

  try {
    const orderRef = db.ref(`p2p_orders/${orderId}`);
    const snap = await orderRef.once("value");
    if (!snap.exists()) return res.status(404).json({ error: "Order not found" });

    const order = snap.val();
    const isAdmin = ADMIN_UIDS.has(req.user.uid);
    if (order.uid !== req.user.uid && !isAdmin) {
      return res.status(403).json({ error: "Not authorized to cancel this order" });
    }
    if (order.status !== "ESCROW_LOCKED") {
      return res.status(400).json({ error: "Only ESCROW_LOCKED orders can be cancelled" });
    }

    if (order.side === "sell") {
      await adjustUserBalance(order.uid, Number(order.cryptoAmount || 0));
    }

    await orderRef.update({
      status: "CANCELLED",
      cancelledAt: admin.database.ServerValue.TIMESTAMP,
      cancelledBy: req.user.uid,
    });

    return res.json({ ok: true, status: "CANCELLED" });
  } catch (err) {
    console.error("cancel error:", err);
    return res.status(500).json({ error: "Failed to cancel order" });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Payx P2P backend running on port ${PORT}`));
