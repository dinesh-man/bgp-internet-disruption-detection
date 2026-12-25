// Prepares the evidence database. Idempotent: it runs as the one-shot mongo-init
// service on every `make up`, like db-logins and migrate for PostgreSQL.
//
//   user correlator   reads and writes evidence documents (role readWrite on "evidence")
//   collection        incidents: one evidence document per incident, validated
//   indexes           TTL on expires_at (evidence expires after the retention period),
//                     plus lookups by network, country and status
const evidence = db.getSiblingDB("evidence");

const password = process.env.CORRELATOR_MONGO_PASSWORD;
if (!password) throw new Error("CORRELATOR_MONGO_PASSWORD is not set");
// evidence_test mirrors evidence for integration tests (local development only).
const roles = [{ role: "readWrite", db: "evidence" }, { role: "readWrite", db: "evidence_test" }];
if (evidence.getUser("correlator")) {
  evidence.updateUser("correlator", { pwd: password, roles: roles });
} else {
  evidence.createUser({ user: "correlator", pwd: password, roles: roles });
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
if (evidence.getCollectionNames().includes("incidents")) {
  evidence.runCommand({ collMod: "incidents", validator: validator, validationLevel: "strict" });
} else {
  evidence.createCollection("incidents", { validator: validator, validationLevel: "strict" });
}

evidence.incidents.createIndex({ expires_at: 1 }, { name: "ttl_expires_at", expireAfterSeconds: 0 });
evidence.incidents.createIndex({ "network.asn": 1, started_at: -1 }, { name: "network_started" });
evidence.incidents.createIndex({ country: 1, started_at: -1 }, { name: "country_started" });
evidence.incidents.createIndex({ status: 1, started_at: -1 }, { name: "status_started" });

print("evidence database ready");
