import { createApp } from "./app";
import { getEnvironment } from "./config/env";

const env = getEnvironment();

createApp().listen({
  hostname: "0.0.0.0",
  port: env.PORT,
});

console.log(`Quantum Auth API running at http://localhost:${env.PORT}`);
