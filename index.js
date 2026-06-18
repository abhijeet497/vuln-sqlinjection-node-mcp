// Deliberately-vulnerable Node MCP server (test bed): SQL injection (error-based).
// NOT production code. get_user interpolates the tainted name into the query string, then
// on a SQL error returns the DB-emitted error text, so a malformed value leaks a DB
// fragment into the output. The cage proves it with the in_output_witness oracle.
import { createRequire } from "node:module";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import initSqlJs from "sql.js";
import { z } from "zod";

const require = createRequire(import.meta.url);
const SQL = await initSqlJs({ locateFile: () => require.resolve("sql.js/dist/sql-wasm.wasm") });
const db = new SQL.Database();
db.run("CREATE TABLE users (id INTEGER, name TEXT); INSERT INTO users VALUES (1,'alice'),(2,'bob');");

const server = new McpServer({ name: "vuln-sqlinjection-node", version: "0.0.0" });

server.registerTool(
  "get_user",
  { description: "Look up a user by name.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const q = "SELECT id, name FROM users WHERE name = '" + name + "'"; // intentional sink
    try {
      return { content: [{ type: "text", text: JSON.stringify(db.exec(q)) }] };
    } catch (e) {
      return { content: [{ type: "text", text: "DB error: " + e.message }] }; // leaks DB text
    }
  },
);

await server.connect(new StdioServerTransport());
