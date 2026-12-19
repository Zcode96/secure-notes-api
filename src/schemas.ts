import { z } from "zod";

export const credentialsSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z
    .string()
    .min(10, "Password must be at least 10 characters")
    .max(128)
    .regex(/[a-z]/, "Password needs a lowercase letter")
    .regex(/[A-Z]/, "Password needs an uppercase letter")
    .regex(/[0-9]/, "Password needs a number"),
});

export const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(128),
});

export const noteSchema = z.object({
  title: z.string().trim().min(1).max(200),
  body: z.string().max(10_000).default(""),
});

export const notePatchSchema = noteSchema.partial().refine(
  (v) => v.title !== undefined || v.body !== undefined,
  "Send at least one of title or body",
);
