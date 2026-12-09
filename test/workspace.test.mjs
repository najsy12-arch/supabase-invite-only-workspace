import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
import { PGlite } from "@electric-sql/pglite";

const A = "00000000-0000-4000-8000-000000000001";
const B = "00000000-0000-4000-8000-000000000002";
const C = "00000000-0000-4000-8000-000000000003";

test("invite-only sharing and revocation in a real PostgreSQL engine", async () => {
  const db = new PGlite();
  try {
    await db.exec("create role authenticated; create role anon; create schema auth; create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$; grant usage on schema auth to authenticated, anon;");
    await db.exec(readFileSync(new URL("../sql/schema.sql", import.meta.url),"utf8"));
    const one = async(q,values=[]) => (await db.query(q,values)).rows[0]?.v;
    const role = async(uid) => {
      await db.exec("reset role");
      await db.query("select set_config('request.jwt.claim.sub',$1,false)",[uid??""]);
      await db.exec(uid ? "set role authenticated" : "set role anon");
    };
    const notes = async(w) => (await db.query("select body from demo_shared_notes where workspace_id=$1",[w])).rows.map(r=>r.body);
    const denied = async(p) => assert.rejects(p, e=>e.code==="42501");
    await role(A);
    const aw = await one("select demo_create_space('Synthetic A') v");
    await db.query("insert into demo_shared_notes(workspace_id,body) values($1,'synthetic A note')",[aw]);
    const token = await one("select demo_invite_member($1,$2) v",[aw,B]);
    const pending = await one("select demo_invite_member($1,$2) v",[aw,B]);
    const expired = await one("select demo_invite_member($1,$2) v",[aw,B]);
    await db.exec("reset role");
    await db.query("update invite_demo_private.invites set expires_at=now()-interval '1 second' where token_hash=sha256(convert_to($1::text,'UTF8'))",[expired]);
    await role(C);
    const cw = await one("select demo_create_space('Synthetic C') v");
    await db.query("insert into demo_shared_notes(workspace_id,body) values($1,'synthetic C note')",[cw]);
    await denied(db.query("select demo_accept_invite($1)",[token]));
    assert.deepEqual(await notes(aw),[]);
    await role(B);
    assert.deepEqual(await notes(aw),[]);
    await denied(db.query("select demo_accept_invite($1)",[expired]));
    assert.equal(await one("select demo_accept_invite($1) v",[token]),aw);
    assert.deepEqual(await notes(aw),["synthetic A note"]);
    assert.deepEqual(await notes(cw),[]);
    await denied(db.query("select demo_accept_invite($1)",[token]));
    await denied(db.query("insert into demo_shared_notes(workspace_id,body) values($1,'not permitted')",[cw]));
    await denied(db.query("select demo_invite_member($1,$2)",[aw,C]));
    await denied(db.query("select * from invite_demo_private.invites"));
    await db.query("update demo_shared_notes set body='synthetic edit' where workspace_id=$1",[aw]);
    assert.deepEqual(await notes(aw),["synthetic edit"]);
    await role(A);
    await db.query("select demo_remove_member($1,$2)",[aw,B]);
    await role(B);
    assert.deepEqual(await notes(aw),[]);
    await denied(db.query("select demo_accept_invite($1)",[pending]));
    await role(null);
    await denied(db.query("select * from demo_shared_notes"));
  } finally { await db.close(); }
});
