# Supabase Invite-Only Workspace

A minimal PostgreSQL example for a workspace whose members can share notes. A workspace owner issues a one-time, 24-hour invite for a specific existing user ID. The recipient accepts while signed in. Members can read and edit notes only in their own spaces. When the owner removes a member, outstanding invites for that recipient are invalidated in the same transaction. Already-copied data cannot be recalled.

## Run the isolated test

```sh
npm install
npm test
```

The tests run the same SQL in embedded PostgreSQL (PGlite) with a small local shim for the authenticated/anonymous roles and `auth.uid()`. Everything is synthetic; no live Supabase project is contacted. Tests cover an outside account, membership approval, expired and reused invites, cross-space reads/writes, member removal, pending invites after removal, and anonymous access. The shim is for tests only.

## Try in a fresh test Supabase project

Apply `sql/schema.sql` as a migration in a fresh project **only**. With ordinary authenticated client sessions, call `demo_create_space`, have the owner call `demo_invite_member` with a recipient’s known user ID, and have that signed-in recipient call `demo_accept_invite`. For production, handle user discovery separately (do not expose an account directory), send the token to the intended user only, avoid logging it, and add rate limits, retention cleanup, audit controls and staging tests. The schema does not send invitations, ship a web UI, or manage account lifecycle. Admin/service credentials must never go in a client. Read the [Supabase RLS documentation](https://supabase.com/docs/guides/database/postgres/row-level-security) before adapting these policies.

## 한국어

가짜 공유 공간 두 개로 초대·가입·권한 제거를 시험하는 예제입니다. 운영 가계부 코드와 실제 이용자 데이터는 없습니다. 위치 공유나 실시간 채널은 포함하지 않습니다.

This is a new standalone example inspired by membership boundaries in a shared budgeting app, not a copy of the production service.

No reuse license has been selected yet.
