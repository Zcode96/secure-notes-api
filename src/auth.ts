import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";

export interface AuthedRequest extends Request {
  userId?: number;
}

export function signToken(userId: number, secret: string): string {
  return jwt.sign({ sub: String(userId) }, secret, {
    algorithm: "HS256",
    expiresIn: "15m",
  });
}

/** Rejects requests without a valid "Authorization: Bearer <token>" header. */
export function requireAuth(secret: string) {
  return (req: AuthedRequest, res: Response, next: NextFunction) => {
    const header = req.headers.authorization ?? "";
    const [scheme, token] = header.split(" ");
    if (scheme !== "Bearer" || !token) {
      return res.status(401).json({ error: "Missing or malformed token" });
    }
    try {
      // Pin the algorithm so a token signed with "none" or another alg is refused.
      const payload = jwt.verify(token, secret, { algorithms: ["HS256"] });
      const sub = typeof payload === "object" ? Number(payload.sub) : NaN;
      if (!Number.isInteger(sub)) throw new Error("bad subject");
      req.userId = sub;
      next();
    } catch {
      return res.status(401).json({ error: "Invalid or expired token" });
    }
  };
}
