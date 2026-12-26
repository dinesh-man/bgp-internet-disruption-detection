// Prepares the evidence databases. Idempotent: it runs as the one-shot mongo-init
// service on every `make up`, like db-logins and migrate for PostgreSQL.
//
//   databases         evidence (live), evidence_replay (historical replays),
//                     evidence_test (integration tests, local only)
//   user correlator   readWrite on those databases
//   collection        incidents: one evidence document per incident, validated
//   indexes           TTL on expires_at (evidence expires after the retention period),
//                     plus lookups by network, country and status
const password = process.env.CORRELATOR_MONGO_PASSWORD;
if (!password) throw new Error("CORRELATOR_MONGO_PASSWORD is not set");

const databases = ["evidence", "evidence_replay", "evidence_test"];
const users = db.getSiblingDB("evidence");
const roles = databases.map((name) => ({ role: "readWrite", db: name }));
if (users.getUser("correlator")) {
  users.updateUser("correlator", { pwd: password, roles: roles });
} else {
  users.createUser({ user: "correlator", pwd: password, roles: roles });
}

// Required fields and types; documents may carry more (the evidence can grow new kinds).
const validator = {
  $jsonSchema: {
    bsonType: "object",
    required: ["_id", "kind", "status", "started_at", "content_hash", "summary"],
    properties: {
      kind: { enum: ["visibility_loss", "possible_hijack", "country_visibility_loss"] },
      status: { enum: ["open", "closed"] },
      started_at: { bsonType: "date" },
      ended_at: { bsonType: "date" },
      expires_at: { bsonType: "date" },
      content_hash: { bsonType: "string", minLength: 64, maxLength: 64 },
      summary: { bsonType: "string" },
      prefixes: { bsonType: "array" },
      members: { bsonType: "array" },
      timeline: { bsonType: "array" },
    },
  },
};

for (const name of ["evidence", "evidence_replay"]) {
  const evidence = db.getSiblingDB(name);
  if (evidence.getCollectionNames().includes("incidents")) {
    evidence.runCommand({ collMod: "incidents", validator: validator, validationLevel: "strict" });
  } else {
    evidence.createCollection("incidents", { validator: validator, validationLevel: "strict" });
  }
  evidence.incidents.createIndex({ expires_at: 1 }, { name: "ttl_expires_at", expireAfterSeconds: 0 });
  evidence.incidents.createIndex({ "network.asn": 1, started_at: -1 }, { name: "network_started" });
  evidence.incidents.createIndex({ country: 1, started_at: -1 }, { name: "country_started" });
  evidence.incidents.createIndex({ status: 1, started_at: -1 }, { name: "status_started" });
}

print("evidence databases ready");
