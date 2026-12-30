import type { RequestHandler } from "express";
import { timingSafeEqual } from "node:crypto";
import { sendErrorPage } from "./errors.ts";

export function validateRequestOrigin(appOrigin: string): RequestHandler {
  return (req, res, next) => {
    if (req.method !== "POST") {
      next();
      return;
    }
    const origin: string | undefined = req.header("Origin");
    if (origin) {
      if (origin === appOrigin) {
        next();
        return;
      }
      sendErrorPage(
        res,
        403,
        "Forbidden",
        "Detected request from outside the origin.",
      );
      return;
    }
    const referer: string | undefined = req.header("Referer");
    if (referer) {
      try {
        const refURL = new URL(referer);
        if (refURL.origin == appOrigin) {
          next();
          return;
        }
        sendErrorPage(
          res,
          403,
          "Forbidden",
          "Detected request from outside the origin.",
        );
        return;
      } catch {
        sendErrorPage(
          res,
          403,
          "Forbidden",
          "Detected request from outside the origin.",
        );
        return;
      }
    }
    sendErrorPage(
      res,
      403,
      "Forbidden",
      "Detected request from outside the origin.",
    );
    return;
  };
}

export function csrfTokensMatch(expected: string, actual: unknown): boolean {
  if (typeof actual !== "string") {
    return false;
  }
  const expBuff = Buffer.from(expected);
  const actBuff = Buffer.from(actual);
  return expBuff.length === actBuff.length && timingSafeEqual(expBuff, actBuff);
}
