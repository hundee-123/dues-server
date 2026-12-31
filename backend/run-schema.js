require("dotenv").config({ path: require("path").join(__dirname, ".env") });
const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");

(async () => {
  const connStr = process.env.DATABASE_URL || "";
  const isLocal =
    connStr.includes("localhost") ||
    connStr.includes("127.0.0.1") ||
    connStr.includes("sslmode=disable");

  const pool = new Pool({
    connectionString: connStr,
    ssl: isLocal ? false : { rejectUnauthorized: false },
  });

  const sql = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
  await pool.query(sql);
  console.log("Schema applied successfully.");
  await pool.end();
})();