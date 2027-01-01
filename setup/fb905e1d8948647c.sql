create table if not exists public.efb_data (
  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  name text not null,
  data text,
  updated_at bigint not null default 0,
  modified timestamptz not null default now(),
  primary key (user_id, name)
);

alter table public.efb_data enable row level security;

drop policy if exists "Your own data only" on public.efb_data;
create policy "Your own data only" on public.efb_data
  for all to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));

grant select, insert, update, delete on public.efb_data to authenticated;

create or replace function public.efb_data_touch() returns trigger
  language plpgsql set search_path = '' as $$
begin
  new.modified := now();
  return new;
end $$;

drop trigger if exists efb_data_touch on public.efb_data;
create trigger efb_data_touch before insert or update on public.efb_data
  for each row execute function public.efb_data_touch();

create table if not exists public.efb_licence_keys (
  key_hash text primary key,
  batch text not null default '',
  made timestamptz not null default now(),
  redeemed_by uuid references auth.users (id) on delete set null,
  redeemed_at timestamptz
);
create index if not exists efb_licence_keys_redeemed_by on public.efb_licence_keys (redeemed_by);
alter table public.efb_licence_keys enable row level security;
revoke all on public.efb_licence_keys from anon, authenticated;

create table if not exists public.efb_trials (
  email_hash text primary key,
  started timestamptz not null default now()
);
-- Extra trial time the owner has given (the dashboard's Extend Trial), on top of the trial's days.
alter table public.efb_trials add column if not exists extended interval not null default interval '0';
alter table public.efb_trials enable row level security;
revoke all on public.efb_trials from anon, authenticated;

create or replace function public.efb_licence_hash(licence_key text) returns text
  language plpgsql immutable set search_path = '' as $$
declare v text := upper(regexp_replace(coalesce(licence_key, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if length(v) = 21 and left(v, 5) = 'GAEFB' then v := substr(v, 6); end if;
  return encode(pg_catalog.sha256(convert_to(v, 'UTF8')), 'hex');
end $$;

create or replace function public.efb_email_hash() returns text
  language sql stable security definer set search_path = '' as $$
  select encode(pg_catalog.sha256(convert_to(lower(u.email), 'UTF8')), 'hex')
  from auth.users u where u.id = auth.uid() and u.email_confirmed_at is not null
$$;

create or replace function public.efb_licence_status() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  h text := public.efb_email_hash();
  t timestamptz;
begin
  if auth.uid() is null or h is null then raise exception 'Sign in first'; end if;
  insert into public.efb_trials (email_hash) values (h) on conflict do nothing;
  select started + extended into t from public.efb_trials where email_hash = h;
  return json_build_object(
    'licensed', exists (select 1 from public.efb_licence_keys where redeemed_by = auth.uid()),
    'trial_ends', t + interval '7 days'
  );
end $$;

create or replace function public.efb_redeem_licence(licence_key text) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  k public.efb_licence_keys;
begin
  if auth.uid() is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select * into k from public.efb_licence_keys where key_hash = public.efb_licence_hash(licence_key) for update;
  if not found then
    return json_build_object('ok', false, 'error', 'That licence key isn''t right. Check it and try again.');
  end if;
  if k.redeemed_by is not null and k.redeemed_by <> auth.uid() then
    return json_build_object('ok', false, 'error', 'That licence key is already in use with another account.');
  end if;
  update public.efb_licence_keys set redeemed_by = auth.uid(), redeemed_at = coalesce(redeemed_at, now())
    where key_hash = k.key_hash;
  return json_build_object('ok', true);
end $$;

create or replace function public.efb_add_licence_keys(key_hashes text[], batch_name text) returns integer
  language plpgsql security definer set search_path = '' as $$
declare n integer;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can add licence keys'; end if;
  insert into public.efb_licence_keys (key_hash, batch)
    select h, coalesce(batch_name, '') from unnest(key_hashes) as h
    where h ~ '^[0-9a-f]{64}$'
    on conflict do nothing;
  get diagnostics n = row_count;
  return n;
end $$;

create or replace function public.efb_licence_key_batches() returns table (batch text, total bigint, used bigint, made timestamptz)
  language plpgsql security definer set search_path = '' as $$
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can see licence keys'; end if;
  return query
    select k.batch, count(*), count(k.redeemed_by), min(k.made)
    from public.efb_licence_keys k group by k.batch order by min(k.made) desc;
end $$;

revoke all on function public.efb_email_hash() from public, anon, authenticated;
revoke all on function public.efb_licence_status() from public, anon;
revoke all on function public.efb_redeem_licence(text) from public, anon;
revoke all on function public.efb_add_licence_keys(text[], text) from public, anon;
revoke all on function public.efb_licence_key_batches() from public, anon;
grant execute on function public.efb_licence_status() to authenticated;
grant execute on function public.efb_redeem_licence(text) to authenticated;
grant execute on function public.efb_add_licence_keys(text[], text) to authenticated;
grant execute on function public.efb_licence_key_batches() to authenticated;

create extension if not exists http with schema extensions;

do $$
begin
  if to_regclass('public.efb_purchases') is not null then
    insert into public.efb_licence_keys (key_hash, batch, made, redeemed_by, redeemed_at)
      select encode(pg_catalog.sha256(convert_to('purchase:' || p.session_id, 'UTF8')), 'hex'), 'Earlier purchase',
        p.created, p.user_id, p.created
      from public.efb_purchases p
      where p.live and not p.refunded and p.user_id is not null
      on conflict do nothing;
  end if;
end $$;

drop function if exists public.efb_buy_url();
drop function if exists public.efb_stripe_status();
drop function if exists public.efb_set_stripe(text, text);
drop function if exists public.efb_claim_purchase();
drop function if exists public.efb_check_refunds(uuid);
drop function if exists public.efb_find_purchases(uuid, text);
drop function if exists public.efb_stripe_get(text);
drop function if exists public.efb_has_purchase(uuid);
drop function if exists public.efb_set_tester(text, boolean);
drop function if exists public.efb_is_tester(uuid);
drop function if exists public.efb_stripe_live();
drop table if exists public.efb_claims;
drop table if exists public.efb_testers;
drop table if exists public.efb_purchases;
drop table if exists public.efb_config;

-- App Store subscriptions (the iPad/iPhone app), one row per subscription (Apple's original
-- transaction id), as Apple last said: status 1 active, 2 expired, 3 billing retry, 4 billing grace
-- period, 5 revoked (refunded); price in thousandths (2990 is 2.99).
create table if not exists public.efb_app_store (
  original_transaction_id text primary key,
  user_id uuid references auth.users (id) on delete set null,
  product_id text,
  status integer not null default 0,
  expires timestamptz,
  renews boolean,
  environment text,
  price bigint,
  currency text,
  started timestamptz,
  checked timestamptz not null default now()
);
create index if not exists efb_app_store_user_id on public.efb_app_store (user_id);
alter table public.efb_app_store enable row level security;
revoke all on public.efb_app_store from anon, authenticated;

create table if not exists public.efb_app_store_claims (
  user_id uuid primary key references auth.users (id) on delete cascade,
  at timestamptz not null
);
alter table public.efb_app_store_claims enable row level security;
revoke all on public.efb_app_store_claims from anon, authenticated;

-- Subscriptions bought with a card (GA-EFB for Windows, through Stripe), one row per subscription, as
-- Stripe last said, with Apple's numbers for the status: 1 active, 2 ended, 4 a payment being tried again.
create table if not exists public.efb_web_subscriptions (
  id text primary key,
  user_id uuid references auth.users (id) on delete set null,
  product_id text,
  status integer not null default 0,
  expires timestamptz,
  renews boolean,
  environment text,
  price bigint,
  currency text,
  started timestamptz,
  checked timestamptz not null default now()
);
create index if not exists efb_web_subscriptions_user_id on public.efb_web_subscriptions (user_id);
alter table public.efb_web_subscriptions enable row level security;
revoke all on public.efb_web_subscriptions from anon, authenticated;

-- Whether an account has a subscription that counts, from the App Store or bought with a card: active (a
-- day's slack while a renewal is checked again) or in the billing grace period.
create or replace function public.efb_has_web_subscription(uid uuid) returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.efb_web_subscriptions w
    where w.user_id = uid
      and (w.status = 4 or (w.status = 1 and coalesce(w.expires, now()) > now() - interval '1 day'))
  )
$$;

create or replace function public.efb_has_subscription(uid uuid) returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.efb_app_store a
    where a.user_id = uid
      and (a.status = 4 or (a.status = 1 and coalesce(a.expires, now()) > now() - interval '1 day'))
  ) or public.efb_has_web_subscription(uid)
$$;

-- Asks GA-EFB's cache (which asks Apple) about the subscription a transaction belongs to, and
-- records it when it's this account's. Null, or why it wasn't.
create or replace function public.efb_app_store_check(txn text, uid uuid) returns text
  language plpgsql security definer set search_path = '' as $$
declare
  r extensions.http_response;
  j jsonb;
begin
  if coalesce(txn, '') !~ '^[0-9]{1,20}$' then return 'That isn''t an App Store purchase.'; end if;
  begin
    perform extensions.http_set_curlopt('CURLOPT_TIMEOUT_MS', '15000');
  exception when others then null;
  end;
  begin
    select * into r from extensions.http((
      'GET', 'https://ga-efb-rain.leontgiscombe.workers.dev/app-store/subscription?transaction=' || txn || '&account=' || uid::text, null, null, null
    )::extensions.http_request);
  exception when others then
    return 'The App Store couldn''t be reached. Try again in a minute.';
  end;
  begin
    j := r.content::jsonb;
  exception when others then j := null;
  end;
  if r.status <> 200 or j is null then
    return coalesce(j ->> 'error', 'The App Store couldn''t be reached (' || r.status || '). Try again in a minute.');
  end if;
  if not coalesce((j ->> 'ok')::boolean, false) or coalesce(j ->> 'original', '') = '' then
    return coalesce(j ->> 'error', 'That purchase wasn''t found in the App Store.');
  end if;
  insert into public.efb_app_store as a
    (original_transaction_id, user_id, product_id, status, expires, renews, environment, price, currency, started, checked)
  values (
    j ->> 'original', uid, j ->> 'product', coalesce((j ->> 'status')::integer, 0),
    to_timestamp((j ->> 'expires')::double precision / 1000), (j ->> 'renews')::boolean, j ->> 'environment',
    (j ->> 'price')::bigint, j ->> 'currency', to_timestamp((j ->> 'purchased')::double precision / 1000), now()
  )
  on conflict (original_transaction_id) do update set
    user_id = excluded.user_id, product_id = excluded.product_id, status = excluded.status, expires = excluded.expires,
    renews = excluded.renews, environment = excluded.environment, price = coalesce(excluded.price, a.price),
    currency = coalesce(excluded.currency, a.currency), started = coalesce(a.started, excluded.started), checked = now();
  return null;
end $$;

-- An account's subscriptions asked about again when they're due to renew (or have lapsed, in case
-- they're renewed), and once a day anyway for refunds: at most once an hour each.
create or replace function public.efb_app_store_refresh(uid uuid) returns void
  language plpgsql security definer set search_path = '' as $$
declare
  a record;
begin
  for a in select * from public.efb_app_store
    where user_id = uid and checked < now() - interval '1 hour'
      and status <> 5
      and (expires is null or expires < now() + interval '1 hour' or checked < now() - interval '1 day')
      -- Long lapsed: no more asking (the app claims it again if it's ever renewed).
      and (expires is null or expires > now() - interval '60 days')
    order by expires desc nulls first limit 3
  loop
    -- Asked, even if Apple couldn't be reached: not again for an hour.
    update public.efb_app_store set checked = now() where original_transaction_id = a.original_transaction_id;
    perform public.efb_app_store_check(a.original_transaction_id, uid);
  end loop;
end $$;

-- The app has just subscribed, or restored its purchases: their transaction ids (a few at most),
-- checked with Apple now. The licence status, and why the last one didn't count if it didn't.
create or replace function public.efb_claim_app_store(transaction_ids text[]) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  last timestamptz;
  txn text;
  err text;
  status json;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select at into last from public.efb_app_store_claims where user_id = uid;
  if last is null or last < now() - interval '3 seconds' then
    insert into public.efb_app_store_claims values (uid, now()) on conflict (user_id) do update set at = excluded.at;
    foreach txn in array coalesce(transaction_ids[1:5], '{}') loop
      err := coalesce(public.efb_app_store_check(txn, uid), err);
    end loop;
  end if;
  status := public.efb_licence_status();
  return json_build_object('status', status, 'error', case when (status ->> 'licensed')::boolean then null else err end);
end $$;

-- Asks GA-EFB's cache (which asks Stripe) what this account has bought with a card, and records it.
-- Null, or why there's nothing.
create or replace function public.efb_web_check(uid uuid) returns text
  language plpgsql security definer set search_path = '' as $$
declare
  r extensions.http_response;
  j jsonb;
begin
  begin
    perform extensions.http_set_curlopt('CURLOPT_TIMEOUT_MS', '15000');
  exception when others then null;
  end;
  begin
    select * into r from extensions.http((
      'GET', 'https://ga-efb-rain.leontgiscombe.workers.dev/stripe/subscription?account=' || uid::text
        || case when exists (select 1 from public.efb_web_subscriptions where user_id = uid) then '&known=1' else '' end, null, null, null
    )::extensions.http_request);
  exception when others then
    return 'Your payment couldn''t be checked. Try again in a minute.';
  end;
  begin
    j := r.content::jsonb;
  exception when others then j := null;
  end;
  if r.status <> 200 or j is null then return 'Your payment couldn''t be checked. Try again in a minute.'; end if;
  if not coalesce((j ->> 'ok')::boolean, false) or coalesce(j ->> 'id', '') = '' then
    -- One made with Stripe's test card stops counting once real payments are on.
    update public.efb_web_subscriptions set status = 2 where user_id = uid and environment = 'Test';
    return coalesce(j ->> 'error', 'No payment has gone through yet.');
  end if;
  insert into public.efb_web_subscriptions as w
    (id, user_id, product_id, status, expires, renews, environment, price, currency, started, checked)
  values (
    j ->> 'id', uid, j ->> 'product', coalesce((j ->> 'status')::integer, 0),
    to_timestamp((j ->> 'expires')::double precision / 1000), (j ->> 'renews')::boolean, j ->> 'environment',
    (j ->> 'price')::bigint, j ->> 'currency', to_timestamp((j ->> 'purchased')::double precision / 1000), now()
  )
  on conflict (id) do update set
    user_id = excluded.user_id, product_id = excluded.product_id, status = excluded.status, expires = excluded.expires,
    renews = excluded.renews, environment = excluded.environment, price = coalesce(excluded.price, w.price),
    currency = coalesce(excluded.currency, w.currency), started = coalesce(w.started, excluded.started), checked = now();
  -- One subscription an account: an earlier one Stripe no longer puts first has ended.
  update public.efb_web_subscriptions set status = 2 where user_id = uid and id <> j ->> 'id' and status <> 2;
  return null;
end $$;

-- Asked about again when it's due to renew (or has lapsed), and once a day for refunds and cancellations:
-- at most once an hour, as the App Store's.
create or replace function public.efb_web_refresh(uid uuid) returns void
  language plpgsql security definer set search_path = '' as $$
declare
  last public.efb_web_subscriptions;
begin
  select * into last from public.efb_web_subscriptions where user_id = uid order by expires desc nulls last limit 1;
  if not found or last.checked > now() - interval '1 hour' or last.expires < now() - interval '60 days' then return; end if;
  if last.expires < now() + interval '1 hour' or last.checked < now() - interval '1 day' then
    update public.efb_web_subscriptions set checked = now() where user_id = uid;
    perform public.efb_web_check(uid);
  end if;
end $$;

-- GA-EFB for Windows has been to the payment page, or to the page for cancelling: looked at with Stripe now.
create or replace function public.efb_claim_web_subscription() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  last timestamptz;
  err text;
  status json;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select at into last from public.efb_app_store_claims where user_id = uid;
  if last is null or last < now() - interval '3 seconds' then
    insert into public.efb_app_store_claims values (uid, now()) on conflict (user_id) do update set at = excluded.at;
    err := public.efb_web_check(uid);
  end if;
  status := public.efb_licence_status();
  return json_build_object('status', status, 'error', case when (status ->> 'licensed')::boolean then null else err end);
end $$;

-- Whether the account is licensed: a licence key it has used, or a subscription (the App Store's or a card's).
create or replace function public.efb_licence_status() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  h text := public.efb_email_hash();
  uid uuid := auth.uid();
  t timestamptz;
begin
  if uid is null or h is null then raise exception 'Sign in first'; end if;
  insert into public.efb_trials (email_hash) values (h) on conflict do nothing;
  select started + extended into t from public.efb_trials where email_hash = h;
  perform public.efb_app_store_refresh(uid);
  perform public.efb_web_refresh(uid);
  return json_build_object(
    'licensed', exists (select 1 from public.efb_licence_keys where redeemed_by = uid) or public.efb_has_subscription(uid),
    'trial_ends', t + interval '7 days',
    'owner', h = '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765',
    -- The subscription, if it has one (current or lapsed; one that counts first), for the app's Settings.
    'subscription', (select json_build_object('store', x.store, 'product', x.product_id, 'status', x.status,
        'expires', x.expires, 'renews', x.renews, 'active', x.active)
      from (
        select 'apple' as store, a.product_id, a.status, a.expires, a.renews,
          (a.status = 4 or (a.status = 1 and coalesce(a.expires, now()) > now() - interval '1 day')) as active
        from public.efb_app_store a where a.user_id = uid
        union all
        select 'card', w.product_id, w.status, w.expires, w.renews,
          (w.status = 4 or (w.status = 1 and coalesce(w.expires, now()) > now() - interval '1 day'))
        from public.efb_web_subscriptions w where w.user_id = uid
      ) x order by x.active desc, x.expires desc nulls last limit 1)
  );
end $$;

revoke all on function public.efb_has_subscription(uuid) from public, anon, authenticated;
revoke all on function public.efb_has_web_subscription(uuid) from public, anon, authenticated;
revoke all on function public.efb_web_check(uuid) from public, anon, authenticated;
revoke all on function public.efb_web_refresh(uuid) from public, anon, authenticated;
revoke all on function public.efb_claim_web_subscription() from public, anon;
grant execute on function public.efb_claim_web_subscription() to authenticated;
revoke all on function public.efb_app_store_check(text, uuid) from public, anon, authenticated;
revoke all on function public.efb_app_store_refresh(uuid) from public, anon, authenticated;
revoke all on function public.efb_claim_app_store(text[]) from public, anon;
grant execute on function public.efb_claim_app_store(text[]) to authenticated;

-- Accounts the owner has deleted from the dashboard (efb_owner_delete_account): when, and the
-- owner's own note (e.g. "Asked by email"). Not who: the point of deleting is that it's gone.
create table if not exists public.efb_deletions (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  note text
);
alter table public.efb_deletions enable row level security;
revoke all on public.efb_deletions from anon, authenticated;

-- The owner's dashboard (site/dashboard): every account and what it has done, and the App Store
-- subscriptions, in one go.
create or replace function public.efb_owner_dashboard() returns json
  language plpgsql security definer set search_path = '' as $$
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can see this'; end if;
  return json_build_object(
    'trial_days', 7,
    'accounts', (select coalesce(json_agg(a order by a.joined desc), '[]'::json) from (
      select
        u.email,
        u.created_at as joined,
        u.last_sign_in_at as last_seen,
        u.email_confirmed_at is not null as confirmed,
        encode(pg_catalog.sha256(convert_to(lower(u.email), 'UTF8')), 'hex') = '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' as owner,
        t.started as trial_started,
        t.started + t.extended + interval '7 days' as trial_ends,
        coalesce(t.extended > interval '0', false) as trial_extended,
        (select min(k.redeemed_at) from public.efb_licence_keys k where k.redeemed_by = u.id) as key_used,
        greatest(
          (select max(s.expires) from public.efb_app_store s where s.user_id = u.id
            and (s.status = 4 or (s.status = 1 and coalesce(s.expires, now()) > now() - interval '1 day'))),
          (select max(w.expires) from public.efb_web_subscriptions w where w.user_id = u.id
            and (w.status = 4 or (w.status = 1 and coalesce(w.expires, now()) > now() - interval '1 day')))) as subscribed,
        public.efb_has_web_subscription(u.id) as by_card,
        exists (select 1 from auth.identities i where i.user_id = u.id and i.provider = 'apple') as apple
      from auth.users u
      left join public.efb_trials t on t.email_hash = encode(pg_catalog.sha256(convert_to(lower(u.email), 'UTF8')), 'hex')
      order by u.created_at desc
      limit 2000
    ) a),
    'subscriptions', (select coalesce(json_agg(s order by s.started desc nulls last), '[]'::json) from (
      select x.* from (
        select 'apple' as store, a.started, a.product_id as product, a.status, a.expires, a.renews, a.environment, a.price, a.currency, u.email
        from public.efb_app_store a left join auth.users u on u.id = a.user_id
        union all
        select 'card', w.started, w.product_id, w.status, w.expires, w.renews, w.environment, w.price, w.currency, u.email
        from public.efb_web_subscriptions w left join auth.users u on u.id = w.user_id
      ) x order by x.started desc nulls last
      limit 1000
    ) s),
    'deletions', (select coalesce(json_agg(d order by d.at desc), '[]'::json) from (
      select x.at, x.note from public.efb_deletions x order by x.at desc limit 200
    ) d)
  );
end $$;

-- The owner gives an account more trial: extra_days from when its trial ends, or from now if it
-- has already ended (the dashboard's Extend Trial). By the account's email, as the trial is.
create or replace function public.efb_owner_extend_trial(target_email text, extra_days integer) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  e text := lower(btrim(coalesce(target_email, '')));
  h text;
  ends timestamptz;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can extend a trial'; end if;
  if extra_days is null or extra_days < 1 or extra_days > 365 then
    return json_build_object('ok', false, 'error', 'Give between 1 and 365 days.');
  end if;
  if not exists (select 1 from auth.users u where lower(u.email) = e) then
    return json_build_object('ok', false, 'error', 'There''s no account with that email.');
  end if;
  h := encode(pg_catalog.sha256(convert_to(e, 'UTF8')), 'hex');
  insert into public.efb_trials (email_hash) values (h) on conflict do nothing;
  update public.efb_trials
    set extended = greatest(started + extended + interval '7 days', now())
      + make_interval(days => extra_days) - started - interval '7 days'
    where email_hash = h
    returning started + extended + interval '7 days' into ends;
  return json_build_object('ok', true, 'trial_ends', ends);
end $$;

-- The dashboard's Set Up, once the account service has had a setup with this in it: fetches the
-- setup with that SHA-256 from GA-EFB's website, checks it and runs it - no SQL editor needed.
-- Owner only, and only ever a setup the website has published.
create or replace function public.efb_run_setup(setup_sha256 text) returns text
  language plpgsql security definer set search_path = '' as $$
declare
  r extensions.http_response;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can run the setup'; end if;
  if coalesce(setup_sha256, '') !~ '^[0-9a-f]{64}$' then raise exception 'That isn''t a GA-EFB setup.'; end if;
  r := extensions.http_get('https://raw.githubusercontent.com/leontgiscombe/ga-efb-releases/gh-pages/setup/' || left(setup_sha256, 16) || '.sql');
  if r.status is distinct from 200 then
    raise exception 'GA-EFB''s setup couldn''t be downloaded (%). Try again in a few minutes.', r.status;
  end if;
  if encode(pg_catalog.sha256(convert_to(r.content, 'UTF8')), 'hex') <> setup_sha256 then
    raise exception 'GA-EFB''s setup didn''t match, so it wasn''t run.';
  end if;
  execute r.content;
  return public.efb_setup_version();
end $$;

-- The owner clears out accounts that never confirmed their email (sign-ups by bots, mostly), once
-- they're a while old. They can't sign in, so they have nothing in GA-EFB; the owner's is never one.
create or replace function public.efb_delete_unconfirmed(older_than_days integer) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  n integer;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can do this'; end if;
  if older_than_days is null or older_than_days < 1 then raise exception 'Only accounts at least a day old.'; end if;
  with gone as (
    delete from auth.users u
    where u.email_confirmed_at is null and u.created_at < now() - make_interval(days => older_than_days)
      and encode(pg_catalog.sha256(convert_to(lower(coalesce(u.email, '')), 'UTF8')), 'hex') <> '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765'
    returning 1
  )
  select count(*) into n from gone;
  return json_build_object('ok', true, 'deleted', n);
end $$;

-- The owner deletes one account from the dashboard (a customer's request, or a spam account), as
-- efb_delete_my_account would: the account, its sign-ins and its data go. App Store records stay
-- without the account (their user_id goes null), and so does the trial's email fingerprint (efb_trials), so signing up again doesn't give a new trial.
-- The email has to be typed again to confirm; never the owner's; an active App Store subscription
-- only when the owner says so (Apple goes on charging until it's cancelled in the person's Apple ID).
create or replace function public.efb_owner_delete_account(account_email text, confirm_email text, note text, even_if_subscribed boolean) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid;
  e text;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can do this'; end if;
  e := lower(trim(coalesce(account_email, '')));
  if e = '' or lower(trim(coalesce(confirm_email, ''))) <> e then
    return json_build_object('ok', false, 'error', 'Type their email exactly to confirm.');
  end if;
  if encode(pg_catalog.sha256(convert_to(e, 'UTF8')), 'hex') = '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then
    return json_build_object('ok', false, 'error', 'Your own account can''t be deleted here.');
  end if;
  select u.id into uid from auth.users u where lower(u.email) = e;
  if uid is null then
    return json_build_object('ok', false, 'error', 'There''s no account with that email (it may already be deleted).');
  end if;
  if public.efb_has_subscription(uid) and not coalesce(even_if_subscribed, false) then
    return json_build_object('ok', false, 'code', 'subscribed',
      'error', case when public.efb_has_web_subscription(uid)
        then 'They have an active subscription paid by card. Cancel it in Stripe first, or they go on being charged.'
        else 'They have an active App Store subscription. Apple goes on charging them until they cancel it in their Apple ID settings.' end);
  end if;
  delete from public.efb_data where user_id = uid;
  delete from auth.users where id = uid;
  insert into public.efb_deletions (note) values (left(nullif(trim(coalesce(note, '')), ''), 200));
  -- Its id, so the dashboard can have the rain cache delete the account's charts' originals (R2, ownCharts.js).
  return json_build_object('ok', true, 'user_id', uid);
end $$;

-- The dashboard's Usage: how much of Supabase's free plan GA-EFB uses (500 MB of database, 50,000
-- monthly active users, 1 GB of files). Active this month: signed in, or a sign-in kept fresh, since
-- the 1st (Supabase's own count, which also sees sign-ins that have since ended, may be a little higher).
create or replace function public.efb_owner_usage() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  since timestamptz := date_trunc('month', now());
  files bigint := 0;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can see this'; end if;
  if to_regclass('storage.objects') is not null then
    execute 'select coalesce(sum((metadata ->> ''size'')::bigint), 0) from storage.objects' into files;
  end if;
  return json_build_object(
    'database_bytes', pg_catalog.pg_database_size(current_database()),
    'database_limit', 500 * 1024 * 1024,
    'file_bytes', files,
    'file_limit', 1024 * 1024 * 1024,
    'accounts', (select count(*) from auth.users),
    'active_month', (select count(*) from auth.users u where u.last_sign_in_at >= since
      or exists (select 1 from auth.sessions x where x.user_id = u.id and coalesce(x.refreshed_at, x.updated_at) >= since)),
    'active_limit', 50000
  );
end $$;

revoke all on function public.efb_owner_dashboard() from public, anon;
revoke all on function public.efb_owner_usage() from public, anon;
grant execute on function public.efb_owner_usage() to authenticated;
revoke all on function public.efb_run_setup(text) from public, anon;
revoke all on function public.efb_owner_extend_trial(text, integer) from public, anon;
grant execute on function public.efb_owner_extend_trial(text, integer) to authenticated;
revoke all on function public.efb_delete_unconfirmed(integer) from public, anon;
revoke all on function public.efb_owner_delete_account(text, text, text, boolean) from public, anon;
grant execute on function public.efb_owner_delete_account(text, text, text, boolean) to authenticated;
grant execute on function public.efb_delete_unconfirmed(integer) to authenticated;
grant execute on function public.efb_owner_dashboard() to authenticated;
grant execute on function public.efb_run_setup(text) to authenticated;

-- Deleting your own account (Settings -> GA-EFB Account -> Delete Account, which Apple requires):
-- the account, its sign-ins and its data go. App Store records stay, without the account (their
-- user_id goes null), and so does the trial's email fingerprint (efb_trials).
-- The owner's account can't be deleted this way.
create or replace function public.efb_delete_my_account() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  signed text := current_setting('request.headers', true)::json ->> 'authorization';
  paying boolean := exists (select 1 from public.efb_web_subscriptions where user_id = uid and status in (1, 4));
  r extensions.http_response;
  stopped boolean := false;
begin
  if uid is null then raise exception 'Sign in first'; end if;
  if public.efb_email_hash() is not distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then
    return json_build_object('ok', false, 'error', 'The owner''s account can''t be deleted from the EFB.');
  end if;
  -- A subscription paid by card stops first (by GA-EFB's cache, shown this same sign-in), or it would go on being
  -- charged with no account to cancel it from. (An App Store one is Apple's to cancel.)
  begin
    perform extensions.http_set_curlopt('CURLOPT_TIMEOUT_MS', '15000');
    select * into r from extensions.http((
      'POST', 'https://ga-efb-rain.leontgiscombe.workers.dev/stripe/cancel', array[extensions.http_header('Authorization', signed)], 'application/json', '{}'
    )::extensions.http_request);
    stopped := r.status = 200;
  exception when others then null;
  end;
  if paying and not stopped then
    return json_build_object('ok', false, 'error', 'Your subscription couldn''t be cancelled just now, so your account hasn''t been deleted. Try again in a minute.');
  end if;
  delete from public.efb_data where user_id = uid;
  delete from auth.users where id = uid;
  return json_build_object('ok', true);
end $$;

revoke all on function public.efb_delete_my_account() from public, anon;
grant execute on function public.efb_delete_my_account() to authenticated;

-- Crew Room: people's names in it, its messages, reports, blocks and who's going on a group flight.
create table if not exists public.efb_crew_people (
  user_id uuid primary key references auth.users (id) on delete cascade,
  name text not null,
  name_key text not null unique,
  owner boolean not null default false,
  rules_at timestamptz,
  banned_at timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists public.efb_crew_messages (
  id bigint generated always as identity primary key,
  room text not null check (room in ('general', 'flights', 'help')),
  user_id uuid not null references auth.users (id) on delete cascade,
  body text not null check (char_length(body) between 1 and 1000),
  flight jsonb,
  created_at timestamptz not null default now(),
  hidden_at timestamptz,
  hidden_by text
);
create index if not exists efb_crew_messages_room on public.efb_crew_messages (room, id);
create index if not exists efb_crew_messages_user on public.efb_crew_messages (user_id, created_at);
create table if not exists public.efb_crew_reports (
  message_id bigint not null references public.efb_crew_messages (id) on delete cascade,
  reporter uuid not null references auth.users (id) on delete cascade,
  reason text,
  at timestamptz not null default now(),
  reviewed_at timestamptz,
  primary key (message_id, reporter)
);
create table if not exists public.efb_crew_blocks (
  blocker uuid not null references auth.users (id) on delete cascade,
  blocked uuid not null references auth.users (id) on delete cascade,
  at timestamptz not null default now(),
  primary key (blocker, blocked)
);
create table if not exists public.efb_crew_going (
  message_id bigint not null references public.efb_crew_messages (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  primary key (message_id, user_id)
);
alter table public.efb_crew_people enable row level security;
alter table public.efb_crew_messages enable row level security;
alter table public.efb_crew_reports enable row level security;
alter table public.efb_crew_blocks enable row level security;
alter table public.efb_crew_going enable row level security;
revoke all on public.efb_crew_people, public.efb_crew_messages, public.efb_crew_reports, public.efb_crew_blocks,
  public.efb_crew_going from anon, authenticated;

-- Friends (asked and accepted, a pair kept once with a < b) and chats of your own: a group of friends, or one
-- friend (direct). Their messages are efb_crew_messages with room 'group' and the chat's id.
create table if not exists public.efb_crew_friends (
  a uuid not null references auth.users (id) on delete cascade,
  b uuid not null references auth.users (id) on delete cascade,
  asked_by uuid not null references auth.users (id) on delete cascade,
  accepted_at timestamptz,
  at timestamptz not null default now(),
  primary key (a, b),
  check (a < b)
);
create table if not exists public.efb_crew_groups (
  id bigint generated always as identity primary key,
  name text,
  direct boolean not null default false,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);
create table if not exists public.efb_crew_members (
  group_id bigint not null references public.efb_crew_groups (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  added_at timestamptz not null default now(),
  primary key (group_id, user_id)
);
create index if not exists efb_crew_members_user on public.efb_crew_members (user_id);
alter table public.efb_crew_messages add column if not exists group_id bigint references public.efb_crew_groups (id) on delete cascade;
alter table public.efb_crew_messages drop constraint if exists efb_crew_messages_room_check;
alter table public.efb_crew_messages add constraint efb_crew_messages_room_check
  check (room in ('general', 'flights', 'help') and group_id is null or room = 'group' and group_id is not null);
create index if not exists efb_crew_messages_group on public.efb_crew_messages (group_id, id) where group_id is not null;
-- For the people columns that refer to accounts, so deleting an account doesn't read whole tables.
create index if not exists efb_crew_reports_reporter on public.efb_crew_reports (reporter);
create index if not exists efb_crew_blocks_blocked on public.efb_crew_blocks (blocked);
create index if not exists efb_crew_going_user on public.efb_crew_going (user_id);
create index if not exists efb_crew_friends_b on public.efb_crew_friends (b);
create index if not exists efb_crew_friends_asked_by on public.efb_crew_friends (asked_by);
create index if not exists efb_crew_groups_created_by on public.efb_crew_groups (created_by);
alter table public.efb_crew_friends enable row level security;
alter table public.efb_crew_groups enable row level security;
alter table public.efb_crew_members enable row level security;
revoke all on public.efb_crew_friends, public.efb_crew_groups, public.efb_crew_members from anon, authenticated;

-- Whether a text has a word Crew Room refuses (crewWords.ts; "f.u.c.k" read as one word).
create or replace function public.efb_crew_bad(t text) returns boolean
  language sql immutable set search_path = '' as $$
  select regexp_replace(lower(coalesce(t, '')), '\m([a-z])[.*_-](?=[a-z]\M)', '\1', 'g') ~* '\m(fuck|shit|cunt|wank|twat|nigg|fagg|motherf|bollock)[a-z]*\M|\m(arse|arsehole|arseholes|ass|asshole|assholes|bastard|bastards|bitch|bitches|bellend|chink|chinks|cock|cocks|dick|dicks|dickhead|dyke|dykes|fag|fags|kike|kikes|paki|pakis|piss|pissed|prick|pricks|pussy|retard|retards|retarded|slag|slut|sluts|spastic|spaz|tosser|tranny|whore|whores)\M'
$$;

-- A name's check (crewWords.ts hasBlockedName): spread out and un-disguised, then the word filter; and,
-- squashed to letters, no root or NAME_PARTS anywhere (SAFE_NAMES aside).
create or replace function public.efb_crew_bad_name(t text) returns boolean
  language plpgsql immutable set search_path = '' as $$
declare
  spread text := regexp_replace(translate(lower(regexp_replace(coalesce(t, ''), '([a-z])([A-Z])', '\1 \2', 'g')), '0134578@$', 'oieastbas'), '[._-]', ' ', 'g');
  squashed text := regexp_replace(spread, '[^a-z]', '', 'g');
  safe text;
begin
  if public.efb_crew_bad(spread) then return true; end if;
  foreach safe in array array['scunthorpe', 'penistone']::text[] loop squashed := replace(squashed, safe, ''); end loop;
  return squashed ~ '(fuck|shit|cunt|wank|twat|nigg|fagg|motherf|bollock|pussy|whore|slut|bitch|penis|vagina|dildo|porn|nazi|hitler|rapist|asshole|arsehole|dickhead|bellend|retard)';
end $$;

-- Your Crew Room name and whether you've accepted its rules (or been banned). Null name: not joined yet.
create or replace function public.efb_crew_me() returns json
  language plpgsql stable security definer set search_path = '' as $$
declare
  p public.efb_crew_people;
begin
  if auth.uid() is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select * into p from public.efb_crew_people where user_id = auth.uid();
  return json_build_object('name', p.name, 'rules', p.rules_at is not null, 'banned', p.banned_at is not null);
end $$;

-- Joining (or changing your name): a name of your own, 3 to 20 letters, digits, spaces, dots, dashes or
-- underscores, not anyone else's, and the rules accepted.
create or replace function public.efb_crew_join(display_name text, accept_rules boolean) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  n text := regexp_replace(btrim(coalesce(display_name, '')), '\s+', ' ', 'g');
  k text;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  if not coalesce(accept_rules, false) then return json_build_object('ok', false, 'error', 'Accept the Crew Room rules first.'); end if;
  if char_length(n) < 3 or char_length(n) > 20 or n !~ '^[A-Za-z0-9][A-Za-z0-9 ._-]*$' then
    return json_build_object('ok', false, 'error', 'Pick a name of 3 to 20 letters or numbers (spaces, dots, dashes and underscores are fine too).');
  end if;
  if public.efb_crew_bad_name(n) or lower(n) ~ '(ga-?efb|admin|moderator|support)' and public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then
    return json_build_object('ok', false, 'error', 'Pick another name.');
  end if;
  k := lower(regexp_replace(n, '[ ._-]', '', 'g'));
  if exists (select 1 from public.efb_crew_people where name_key = k and user_id <> uid) then
    return json_build_object('ok', false, 'error', 'Someone already has that name. Try another.');
  end if;
  insert into public.efb_crew_people (user_id, name, name_key, owner, rules_at)
    values (uid, n, k, public.efb_email_hash() = '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765', now())
    on conflict (user_id) do update set name = excluded.name, name_key = excluded.name_key, rules_at = now();
  return json_build_object('ok', true, 'name', n);
end $$;

-- A room's messages for you: the newest (up to 'most'), or those after 'after_id' (the app asks every few
-- seconds while it's open). Not hidden ones, a banned person's, or those of people you've blocked.
create or replace function public.efb_crew_messages(room_name text, after_id bigint, most integer) returns json
  language plpgsql stable security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  return (select coalesce(json_agg(m order by m.id), '[]'::json) from (
    select x.id, x.body, x.flight, x.created_at as at, p.name, p.owner, x.user_id = uid as mine,
      (select count(*) from public.efb_crew_going g where g.message_id = x.id) as going,
      exists (select 1 from public.efb_crew_going g where g.message_id = x.id and g.user_id = uid) as im_going,
      exists (select 1 from public.efb_crew_reports r where r.message_id = x.id and r.reporter = uid) as reported
    from public.efb_crew_messages x
    join public.efb_crew_people p on p.user_id = x.user_id
    where x.room = room_name and x.hidden_at is null and p.banned_at is null
      and x.id > coalesce(after_id, 0)
      and not exists (select 1 from public.efb_crew_blocks b where b.blocker = uid and b.blocked = x.user_id)
    order by x.id desc
    limit least(greatest(coalesce(most, 60), 1), 200)
  ) m);
end $$;

-- Posting. A group flight (only in "flights") has a title, a time in the next 90 days, From and To
-- (airfield codes) and an aircraft. No more than 8 messages a minute or 200 a day each.
create or replace function public.efb_crew_post(room_name text, message text, flight jsonb) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  p public.efb_crew_people;
  b text := btrim(coalesce(message, ''));
  f jsonb := null;
  t timestamptz;
  new_id bigint;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select * into p from public.efb_crew_people where user_id = uid;
  if p.user_id is null or p.rules_at is null then return json_build_object('ok', false, 'error', 'Join Crew Room first.'); end if;
  if p.banned_at is not null then return json_build_object('ok', false, 'error', 'You can''t post in Crew Room.'); end if;
  if room_name not in ('general', 'flights', 'help') then return json_build_object('ok', false, 'error', 'There''s no such room.'); end if;
  if flight is not null and jsonb_typeof(flight) = 'object' then
    if room_name <> 'flights' then return json_build_object('ok', false, 'error', 'Group flights go in Group flights.'); end if;
    begin
      t := (flight ->> 'when')::timestamptz;
    exception when others then t := null;
    end;
    if t is null or t < now() - interval '1 hour' or t > now() + interval '90 days' then
      return json_build_object('ok', false, 'error', 'Give the flight a time in the next 90 days.');
    end if;
    f := jsonb_build_object(
      'title', left(btrim(coalesce(flight ->> 'title', '')), 60),
      'when', to_char(t at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'from', upper(left(regexp_replace(coalesce(flight ->> 'from', ''), '[^A-Za-z0-9]', '', 'g'), 4)),
      'to', upper(left(regexp_replace(coalesce(flight ->> 'to', ''), '[^A-Za-z0-9]', '', 'g'), 4)),
      'aircraft', left(btrim(coalesce(flight ->> 'aircraft', '')), 40));
    if f ->> 'title' = '' then return json_build_object('ok', false, 'error', 'Give the flight a title.'); end if;
    if b = '' then b := f ->> 'title'; end if;
  end if;
  if b = '' then return json_build_object('ok', false, 'error', 'Type a message first.'); end if;
  if char_length(b) > 1000 then return json_build_object('ok', false, 'error', 'That''s too long: 1,000 characters at most.'); end if;
  if public.efb_crew_bad(b) or public.efb_crew_bad(f ->> 'title') or public.efb_crew_bad(f ->> 'aircraft') then
    return json_build_object('ok', false, 'code', 'words', 'error', 'That has words Crew Room doesn''t allow. Please reword it.');
  end if;
  if (select count(*) from public.efb_crew_messages where user_id = uid and created_at > now() - interval '1 minute') >= 8
    or (select count(*) from public.efb_crew_messages where user_id = uid and created_at > now() - interval '1 day') >= 200 then
    return json_build_object('ok', false, 'error', 'Slow down a little: try again in a minute.');
  end if;
  insert into public.efb_crew_messages (room, user_id, body, flight) values (room_name, uid, b, f) returning id into new_id;
  -- Crew Room keeps 90 days.
  delete from public.efb_crew_messages where created_at < now() - interval '90 days';
  return json_build_object('ok', true, 'id', new_id);
end $$;

-- Deleting one of your own messages.
create or replace function public.efb_crew_delete(message_id bigint) returns json
  language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  delete from public.efb_crew_messages where id = message_id and user_id = auth.uid();
  return json_build_object('ok', true);
end $$;

-- Reporting a message (not your own). Three people's reports hide it until the owner looks.
create or replace function public.efb_crew_report(message_id bigint, reason text) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  author uuid;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select m.user_id into author from public.efb_crew_messages m where m.id = message_id
    and (m.group_id is null or exists (select 1 from public.efb_crew_members k where k.group_id = m.group_id and k.user_id = uid));
  if author is null then return json_build_object('ok', true); end if;
  if author = uid then return json_build_object('ok', false, 'error', 'That''s your own message.'); end if;
  insert into public.efb_crew_reports (message_id, reporter, reason) values (message_id, uid, left(btrim(coalesce(reason, '')), 200))
    on conflict do nothing;
  if (select count(*) from public.efb_crew_reports r where r.message_id = efb_crew_report.message_id and r.reviewed_at is null) >= 3 then
    update public.efb_crew_messages set hidden_at = now(), hidden_by = 'reports' where id = message_id and hidden_at is null;
  end if;
  return json_build_object('ok', true);
end $$;

-- Blocking a message's author: none of their messages show to you any more. Unblocking by their name.
create or replace function public.efb_crew_block(message_id bigint) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  author uuid;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  select m.user_id into author from public.efb_crew_messages m where m.id = message_id
    and (m.group_id is null or exists (select 1 from public.efb_crew_members k where k.group_id = m.group_id and k.user_id = uid));
  if author is null or author = uid then return json_build_object('ok', false, 'error', 'They can''t be blocked.'); end if;
  insert into public.efb_crew_blocks (blocker, blocked) values (uid, author) on conflict do nothing;
  -- Blocking ends a friendship, and leaves a one-to-one chat with them.
  delete from public.efb_crew_friends f where (f.a, f.b) = (least(uid, author), greatest(uid, author));
  delete from public.efb_crew_members k using public.efb_crew_groups g
    where k.group_id = g.id and g.direct and k.user_id = uid
      and exists (select 1 from public.efb_crew_members o where o.group_id = g.id and o.user_id = author);
  return json_build_object('ok', true);
end $$;

create or replace function public.efb_crew_unblock(person text) returns json
  language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  delete from public.efb_crew_blocks b using public.efb_crew_people p
    where b.blocker = auth.uid() and b.blocked = p.user_id and p.name = person;
  return json_build_object('ok', true);
end $$;

create or replace function public.efb_crew_blocked() returns json
  language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  return (select coalesce(json_agg(p.name order by p.name), '[]'::json)
    from public.efb_crew_blocks b join public.efb_crew_people p on p.user_id = b.blocked where b.blocker = auth.uid());
end $$;

-- Going (or not) on a group flight.
create or replace function public.efb_crew_going(message_id bigint, going boolean) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  if not exists (select 1 from public.efb_crew_messages m where m.id = message_id and m.flight is not null) then
    return json_build_object('ok', false, 'error', 'That flight has gone.');
  end if;
  if coalesce(going, false) then
    insert into public.efb_crew_going (message_id, user_id) values (message_id, uid) on conflict do nothing;
  else
    delete from public.efb_crew_going g where g.message_id = efb_crew_going.message_id and g.user_id = uid;
  end if;
  return json_build_object('ok', true,
    'going', (select count(*) from public.efb_crew_going g where g.message_id = efb_crew_going.message_id));
end $$;

-- The owner's dashboard: reported messages not yet looked at (hidden or not), with who wrote them, and
-- how busy Crew Room is.
create or replace function public.efb_owner_crew() returns json
  language plpgsql stable security definer set search_path = '' as $$
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can see this'; end if;
  return json_build_object(
    'people', (select count(*) from public.efb_crew_people),
    'banned', (select coalesce(json_agg(json_build_object('name', p.name, 'email', u.email, 'at', p.banned_at) order by p.banned_at desc), '[]'::json)
      from public.efb_crew_people p left join auth.users u on u.id = p.user_id where p.banned_at is not null),
    'messages_week', (select count(*) from public.efb_crew_messages where created_at > now() - interval '7 days'),
    'reports', (select coalesce(json_agg(r order by r.last_report desc), '[]'::json) from (
      select m.id, m.room, m.body, m.flight, m.created_at as at, m.hidden_at, m.hidden_by,
        case when m.group_id is null then null when g.direct then 'One-to-one chat' else 'Group: ' || coalesce(g.name, '') end as chat,
        p.name, u.email, p.banned_at is not null as banned,
        count(r.*) as count, max(r.at) as last_report,
        json_agg(nullif(r.reason, '') order by r.at) filter (where nullif(r.reason, '') is not null) as reasons
      from public.efb_crew_messages m
      join public.efb_crew_reports r on r.message_id = m.id and r.reviewed_at is null
      join public.efb_crew_people p on p.user_id = m.user_id
      left join auth.users u on u.id = m.user_id
      left join public.efb_crew_groups g on g.id = m.group_id
      group by m.id, p.name, u.email, p.banned_at, g.direct, g.name
      limit 200
    ) r)
  );
end $$;

-- The owner's decision on a reported message: 'keep' (show it again, reports closed), 'delete' (gone).
create or replace function public.efb_owner_crew_decide(message_id bigint, decision text) returns json
  language plpgsql security definer set search_path = '' as $$
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can do this'; end if;
  if decision = 'delete' then
    delete from public.efb_crew_messages where id = message_id;
  elsif decision = 'keep' then
    update public.efb_crew_messages set hidden_at = null, hidden_by = null where id = message_id;
    update public.efb_crew_reports r set reviewed_at = now() where r.message_id = efb_owner_crew_decide.message_id and r.reviewed_at is null;
  else
    return json_build_object('ok', false, 'error', 'Keep or delete?');
  end if;
  return json_build_object('ok', true);
end $$;

-- Banning (or letting back) a message's author, or a person by their Crew Room name: a banned person
-- can't post, and their messages no longer show to anyone.
create or replace function public.efb_owner_crew_ban(message_id bigint, person text, ban boolean) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  who uuid;
begin
  if public.efb_email_hash() is distinct from '1fbc972a70cb0a897e5057a0c934cd200f3ce5df319efa6ce96f2a02859d9765' then raise exception 'Only the owner can do this'; end if;
  if message_id is not null then select user_id into who from public.efb_crew_messages where id = message_id;
  else select user_id into who from public.efb_crew_people where name = person; end if;
  if who is null then return json_build_object('ok', false, 'error', 'They aren''t in Crew Room any more.'); end if;
  if exists (select 1 from public.efb_crew_people where user_id = who and owner) then
    return json_build_object('ok', false, 'error', 'That''s you.');
  end if;
  update public.efb_crew_people set banned_at = case when coalesce(ban, true) then now() end where user_id = who;
  if coalesce(ban, true) then
    update public.efb_crew_reports r set reviewed_at = now() from public.efb_crew_messages m
      where m.id = r.message_id and m.user_id = who and r.reviewed_at is null;
  end if;
  return json_build_object('ok', true);
end $$;


-- ---- Friends and chats of your own ----

-- Whether someone can use Crew Room's people features (joined, rules accepted, not banned): their id, or null.
create or replace function public.efb_crew_person(person text) returns uuid
  language sql stable security definer set search_path = '' as $$
  select user_id from public.efb_crew_people
  where name_key = lower(regexp_replace(btrim(coalesce(person, '')), '[ ._-]', '', 'g')) and rules_at is not null and banned_at is null
$$;

create or replace function public.efb_crew_ready() returns uuid
  language plpgsql stable security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  if not exists (select 1 from public.efb_crew_people where user_id = uid and rules_at is not null and banned_at is null) then
    return null;
  end if;
  return uid;
end $$;

create or replace function public.efb_crew_are_friends(x uuid, y uuid) returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.efb_crew_friends where (a, b) = (least(x, y), greatest(x, y)) and accepted_at is not null)
$$;

-- Asking someone (by their Crew Room name) to be friends; if they'd already asked you, you're friends.
create or replace function public.efb_crew_friend_request(person text) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  them uuid := public.efb_crew_person(person);
  f public.efb_crew_friends;
begin
  if uid is null then return json_build_object('ok', false, 'error', 'Join Crew Room first.'); end if;
  if them is null then return json_build_object('ok', false, 'error', 'There''s nobody called that in Crew Room.'); end if;
  if them = uid then return json_build_object('ok', false, 'error', 'That''s you.'); end if;
  -- Blocked either way: says nothing, so nobody learns they're blocked.
  if exists (select 1 from public.efb_crew_blocks where (blocker, blocked) in ((uid, them), (them, uid))) then
    return json_build_object('ok', true, 'state', 'asked');
  end if;
  select * into f from public.efb_crew_friends where (a, b) = (least(uid, them), greatest(uid, them));
  if f.a is not null then
    if f.accepted_at is not null then return json_build_object('ok', true, 'state', 'friends'); end if;
    if f.asked_by = them then
      update public.efb_crew_friends set accepted_at = now() where (a, b) = (f.a, f.b);
      return json_build_object('ok', true, 'state', 'friends');
    end if;
    return json_build_object('ok', true, 'state', 'asked');
  end if;
  if (select count(*) from public.efb_crew_friends where asked_by = uid and at > now() - interval '1 day') >= 30 then
    return json_build_object('ok', false, 'error', 'That''s a lot of friend requests today: try again tomorrow.');
  end if;
  insert into public.efb_crew_friends (a, b, asked_by) values (least(uid, them), greatest(uid, them), uid);
  return json_build_object('ok', true, 'state', 'asked');
end $$;

-- Answering a request (accept or decline), or ending a friendship or a request you made: accept false.
create or replace function public.efb_crew_friend_answer(person text, accept boolean) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  them uuid;
begin
  if uid is null then return json_build_object('ok', false, 'error', 'Join Crew Room first.'); end if;
  select user_id into them from public.efb_crew_people where name = person;
  if them is null then return json_build_object('ok', true); end if;
  if coalesce(accept, false) then
    update public.efb_crew_friends set accepted_at = now()
      where (a, b) = (least(uid, them), greatest(uid, them)) and asked_by = them and accepted_at is null;
  else
    delete from public.efb_crew_friends where (a, b) = (least(uid, them), greatest(uid, them));
  end if;
  return json_build_object('ok', true);
end $$;

-- Your friends, requests to you, and yours still waiting.
create or replace function public.efb_crew_friends() returns json
  language plpgsql stable security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
begin
  if uid is null then return json_build_object('friends', '[]'::json, 'incoming', '[]'::json, 'outgoing', '[]'::json); end if;
  return (with mine as (
      select case when f.a = uid then f.b else f.a end as other, f.accepted_at, f.asked_by
      from public.efb_crew_friends f where uid in (f.a, f.b))
    select json_build_object(
      'friends', coalesce((select json_agg(p.name order by lower(p.name)) from mine m join public.efb_crew_people p on p.user_id = m.other
        where m.accepted_at is not null and p.banned_at is null), '[]'::json),
      'incoming', coalesce((select json_agg(p.name order by lower(p.name)) from mine m join public.efb_crew_people p on p.user_id = m.other
        where m.accepted_at is null and m.asked_by = m.other and p.banned_at is null), '[]'::json),
      'outgoing', coalesce((select json_agg(p.name order by lower(p.name)) from mine m join public.efb_crew_people p on p.user_id = m.other
        where m.accepted_at is null and m.asked_by = uid and p.banned_at is null), '[]'::json)));
end $$;

-- A new group chat with some of your friends (up to 50 people).
create or replace function public.efb_crew_group_create(group_name text, people text[]) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  n text := regexp_replace(btrim(coalesce(group_name, '')), '\s+', ' ', 'g');
  gid bigint;
  person text;
  them uuid;
begin
  if uid is null then return json_build_object('ok', false, 'error', 'Join Crew Room first.'); end if;
  if char_length(n) < 1 or char_length(n) > 40 then return json_build_object('ok', false, 'error', 'Give the group a name (40 letters at most).'); end if;
  if public.efb_crew_bad_name(n) then return json_build_object('ok', false, 'error', 'Pick another name for the group.'); end if;
  if coalesce(array_length(people, 1), 0) < 1 then return json_build_object('ok', false, 'error', 'Add at least one friend.'); end if;
  if array_length(people, 1) > 49 then return json_build_object('ok', false, 'error', 'A group can have 50 people at most.'); end if;
  if (select count(*) from public.efb_crew_groups where created_by = uid and created_at > now() - interval '1 day') >= 20 then
    return json_build_object('ok', false, 'error', 'That''s a lot of new chats today: try again tomorrow.');
  end if;
  insert into public.efb_crew_groups (name, created_by) values (n, uid) returning id into gid;
  insert into public.efb_crew_members (group_id, user_id) values (gid, uid);
  foreach person in array people loop
    them := public.efb_crew_person(person);
    if them is not null and public.efb_crew_are_friends(uid, them) then
      insert into public.efb_crew_members (group_id, user_id) values (gid, them) on conflict do nothing;
    end if;
  end loop;
  return json_build_object('ok', true, 'id', gid);
end $$;

-- The one-to-one chat with a friend (made the first time).
create or replace function public.efb_crew_direct(person text) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  them uuid := public.efb_crew_person(person);
  gid bigint;
begin
  if uid is null then return json_build_object('ok', false, 'error', 'Join Crew Room first.'); end if;
  if them is null or not public.efb_crew_are_friends(uid, them) then
    return json_build_object('ok', false, 'error', 'You can message friends only. Send them a friend request first.');
  end if;
  -- One per pair, found by its key (the two ids); either can have left it, and comes back to it.
  select g.id into gid from public.efb_crew_groups g where g.direct and g.name = least(uid, them)::text || greatest(uid, them)::text limit 1;
  if gid is null then
    insert into public.efb_crew_groups (name, direct, created_by) values (least(uid, them)::text || greatest(uid, them)::text, true, uid) returning id into gid;
  end if;
  insert into public.efb_crew_members (group_id, user_id) values (gid, uid), (gid, them) on conflict do nothing;
  return json_build_object('ok', true, 'id', gid);
end $$;

-- Adding a friend to a group you're in (not a one-to-one chat).
create or replace function public.efb_crew_group_add(group_id bigint, person text) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  them uuid := public.efb_crew_person(person);
begin
  if uid is null then return json_build_object('ok', false, 'error', 'Join Crew Room first.'); end if;
  if not exists (select 1 from public.efb_crew_members k join public.efb_crew_groups g on g.id = k.group_id
      where k.group_id = efb_crew_group_add.group_id and k.user_id = uid and not g.direct) then
    return json_build_object('ok', false, 'error', 'That chat has gone.');
  end if;
  if them is null or not public.efb_crew_are_friends(uid, them) then return json_build_object('ok', false, 'error', 'You can add friends only.'); end if;
  if (select count(*) from public.efb_crew_members k where k.group_id = efb_crew_group_add.group_id) >= 50 then
    return json_build_object('ok', false, 'error', 'A group can have 50 people at most.');
  end if;
  insert into public.efb_crew_members (group_id, user_id) values (efb_crew_group_add.group_id, them) on conflict do nothing;
  return json_build_object('ok', true);
end $$;

-- Leaving a chat (a group with nobody left goes, with its messages).
create or replace function public.efb_crew_group_leave(group_id bigint) returns json
  language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  delete from public.efb_crew_members k where k.group_id = efb_crew_group_leave.group_id and k.user_id = auth.uid();
  delete from public.efb_crew_groups g where g.id = efb_crew_group_leave.group_id
    and not exists (select 1 from public.efb_crew_members k where k.group_id = g.id);
  return json_build_object('ok', true);
end $$;

-- Who's in a chat you're in.
create or replace function public.efb_crew_group_members(group_id bigint) returns json
  language plpgsql stable security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  if not exists (select 1 from public.efb_crew_members k where k.group_id = efb_crew_group_members.group_id and k.user_id = uid) then
    return '[]'::json;
  end if;
  return (select coalesce(json_agg(p.name order by lower(p.name)), '[]'::json) from public.efb_crew_members k
    join public.efb_crew_people p on p.user_id = k.user_id where k.group_id = efb_crew_group_members.group_id and p.banned_at is null);
end $$;

-- A chat's messages for you (as efb_crew_messages, for a chat you're in).
create or replace function public.efb_crew_chat(group_id bigint, after_id bigint, most integer) returns json
  language plpgsql stable security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  if not exists (select 1 from public.efb_crew_members k where k.group_id = efb_crew_chat.group_id and k.user_id = uid) then
    return '[]'::json;
  end if;
  return (select coalesce(json_agg(m order by m.id), '[]'::json) from (
    select x.id, x.body, null::jsonb as flight, x.created_at as at, p.name, p.owner, x.user_id = uid as mine,
      0 as going, false as im_going,
      exists (select 1 from public.efb_crew_reports r where r.message_id = x.id and r.reporter = uid) as reported
    from public.efb_crew_messages x
    join public.efb_crew_people p on p.user_id = x.user_id
    where x.group_id = efb_crew_chat.group_id and x.hidden_at is null and p.banned_at is null
      and x.id > coalesce(after_id, 0)
      and not exists (select 1 from public.efb_crew_blocks b where b.blocker = uid and b.blocked = x.user_id)
    order by x.id desc
    limit least(greatest(coalesce(most, 60), 1), 200)
  ) m);
end $$;

-- Posting in a chat you're in (the same checks and limits as the rooms).
create or replace function public.efb_crew_chat_post(group_id bigint, message text) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  b text := btrim(coalesce(message, ''));
  new_id bigint;
begin
  if uid is null then return json_build_object('ok', false, 'error', 'You can''t post in Crew Room.'); end if;
  if not exists (select 1 from public.efb_crew_members k where k.group_id = efb_crew_chat_post.group_id and k.user_id = uid) then
    return json_build_object('ok', false, 'error', 'That chat has gone.');
  end if;
  if b = '' then return json_build_object('ok', false, 'error', 'Type a message first.'); end if;
  if char_length(b) > 1000 then return json_build_object('ok', false, 'error', 'That''s too long: 1,000 characters at most.'); end if;
  if public.efb_crew_bad(b) then
    return json_build_object('ok', false, 'code', 'words', 'error', 'That has words Crew Room doesn''t allow. Please reword it.');
  end if;
  if (select count(*) from public.efb_crew_messages where user_id = uid and created_at > now() - interval '1 minute') >= 8
    or (select count(*) from public.efb_crew_messages where user_id = uid and created_at > now() - interval '1 day') >= 200 then
    return json_build_object('ok', false, 'error', 'Slow down a little: try again in a minute.');
  end if;
  insert into public.efb_crew_messages (room, group_id, user_id, body) values ('group', efb_crew_chat_post.group_id, uid, b) returning id into new_id;
  delete from public.efb_crew_messages where created_at < now() - interval '90 days';
  return json_build_object('ok', true, 'id', new_id);
end $$;

-- The chat list: each room's and each of your chats' last message, and friend requests waiting.
create or replace function public.efb_crew_chats() returns json
  language plpgsql stable security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  return json_build_object(
    'rooms', (select coalesce(json_agg(r), '[]'::json) from (
      select room.name as room, last.id as last_id, last.body as last_body, last.name as last_name, last.at as last_at
      from (values ('general'), ('flights'), ('help')) as room(name)
      left join lateral (
        select x.id, x.body, p.name, x.created_at as at from public.efb_crew_messages x join public.efb_crew_people p on p.user_id = x.user_id
        where x.room = room.name and x.hidden_at is null and p.banned_at is null
          and not exists (select 1 from public.efb_crew_blocks b where b.blocker = uid and b.blocked = x.user_id)
          and not exists (select 1 from public.efb_crew_reports r where r.message_id = x.id and r.reporter = uid)
        order by x.id desc limit 1) last on true) r),
    'chats', (select coalesce(json_agg(c order by coalesce(c.last_at, c.created_at) desc), '[]'::json) from (
      select g.id, g.direct, g.created_at,
        case when g.direct then (select p.name from public.efb_crew_members o join public.efb_crew_people p on p.user_id = o.user_id
          where o.group_id = g.id and o.user_id <> uid limit 1) else g.name end as name,
        (select count(*) from public.efb_crew_members o where o.group_id = g.id) as members,
        last.id as last_id, last.body as last_body, last.name as last_name, last.at as last_at
      from public.efb_crew_members k join public.efb_crew_groups g on g.id = k.group_id
      left join lateral (
        select x.id, x.body, p.name, x.created_at as at from public.efb_crew_messages x join public.efb_crew_people p on p.user_id = x.user_id
        where x.group_id = g.id and x.hidden_at is null and p.banned_at is null
          and not exists (select 1 from public.efb_crew_blocks b where b.blocker = uid and b.blocked = x.user_id)
          and not exists (select 1 from public.efb_crew_reports r where r.message_id = x.id and r.reporter = uid)
        order by x.id desc limit 1) last on true
      where k.user_id = uid) c),
    'requests', (select count(*) from public.efb_crew_friends f where uid in (f.a, f.b) and f.accepted_at is null and f.asked_by <> uid));
end $$;

revoke all on function public.efb_crew_bad(text) from public, anon;
revoke all on function public.efb_crew_bad_name(text) from public, anon;
revoke all on function public.efb_crew_me() from public, anon;
revoke all on function public.efb_crew_join(text, boolean) from public, anon;
revoke all on function public.efb_crew_messages(text, bigint, integer) from public, anon;
revoke all on function public.efb_crew_post(text, text, jsonb) from public, anon;
revoke all on function public.efb_crew_delete(bigint) from public, anon;
revoke all on function public.efb_crew_report(bigint, text) from public, anon;
revoke all on function public.efb_crew_block(bigint) from public, anon;
revoke all on function public.efb_crew_unblock(text) from public, anon;
revoke all on function public.efb_crew_blocked() from public, anon;
revoke all on function public.efb_crew_going(bigint, boolean) from public, anon;
revoke all on function public.efb_owner_crew() from public, anon;
revoke all on function public.efb_owner_crew_decide(bigint, text) from public, anon;
revoke all on function public.efb_owner_crew_ban(bigint, text, boolean) from public, anon;
grant execute on function public.efb_crew_me(), public.efb_crew_join(text, boolean), public.efb_crew_messages(text, bigint, integer),
  public.efb_crew_post(text, text, jsonb), public.efb_crew_delete(bigint), public.efb_crew_report(bigint, text),
  public.efb_crew_block(bigint), public.efb_crew_unblock(text), public.efb_crew_blocked(), public.efb_crew_going(bigint, boolean),
  public.efb_owner_crew(), public.efb_owner_crew_decide(bigint, text), public.efb_owner_crew_ban(bigint, text, boolean) to authenticated;
revoke all on function public.efb_crew_person(text) from public, anon, authenticated;
revoke all on function public.efb_crew_ready() from public, anon, authenticated;
revoke all on function public.efb_crew_are_friends(uuid, uuid) from public, anon, authenticated;
revoke all on function public.efb_crew_friend_request(text) from public, anon;
revoke all on function public.efb_crew_friend_answer(text, boolean) from public, anon;
revoke all on function public.efb_crew_friends() from public, anon;
revoke all on function public.efb_crew_group_create(text, text[]) from public, anon;
revoke all on function public.efb_crew_direct(text) from public, anon;
revoke all on function public.efb_crew_group_add(bigint, text) from public, anon;
revoke all on function public.efb_crew_group_leave(bigint) from public, anon;
revoke all on function public.efb_crew_group_members(bigint) from public, anon;
revoke all on function public.efb_crew_chat(bigint, bigint, integer) from public, anon;
revoke all on function public.efb_crew_chat_post(bigint, text) from public, anon;
revoke all on function public.efb_crew_chats() from public, anon;
grant execute on function public.efb_crew_friend_request(text), public.efb_crew_friend_answer(text, boolean), public.efb_crew_friends(),
  public.efb_crew_group_create(text, text[]), public.efb_crew_direct(text), public.efb_crew_group_add(bigint, text),
  public.efb_crew_group_leave(bigint), public.efb_crew_group_members(bigint), public.efb_crew_chat(bigint, bigint, integer),
  public.efb_crew_chat_post(bigint, text), public.efb_crew_chats() to authenticated;

-- ---- The sky: a group flight's aircraft on each other's Map ----

-- Where each person sharing on a group flight has their simulated aircraft: one row each, only the latest, gone when
-- they stop (or land), and never kept more than 10 minutes. It's the sim's position, not the person's.
create table if not exists public.efb_crew_sky (
  user_id uuid primary key references auth.users (id) on delete cascade,
  message_id bigint not null references public.efb_crew_messages (id) on delete cascade,
  lat double precision not null,
  lon double precision not null,
  alt_ft integer not null,
  track smallint not null,
  gs_kt smallint not null,
  on_ground boolean not null,
  at timestamptz not null default now()
);
create index if not exists efb_crew_sky_message on public.efb_crew_sky (message_id);
alter table public.efb_crew_sky enable row level security;
revoke all on public.efb_crew_sky from anon, authenticated;

-- Whether someone is on a group flight that's on now (theirs, or they've said "I'm in"): from an hour before its time
-- to 6 hours after, and not hidden, a banned person's or by someone they've blocked.
create or replace function public.efb_crew_on_flight(who uuid, flight_id bigint) returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.efb_crew_messages m join public.efb_crew_people p on p.user_id = m.user_id
    where m.id = flight_id and m.room = 'flights' and m.flight is not null and m.hidden_at is null and p.banned_at is null
      and (m.flight ->> 'when')::timestamptz between now() - interval '6 hours' and now() + interval '1 hour'
      and (m.user_id = who or exists (select 1 from public.efb_crew_going g where g.message_id = m.id and g.user_id = who))
      and not exists (select 1 from public.efb_crew_blocks b where b.blocker = who and b.blocked = m.user_id))
$$;

-- Your group flights that are on now, the nearest in time first. Nothing for someone who hasn't joined Crew Room.
create or replace function public.efb_crew_sky_flights() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
begin
  if uid is null then return '[]'::json; end if;
  -- Old places go whenever anybody looks, not only when somebody shares.
  delete from public.efb_crew_sky where at < now() - interval '10 minutes';
  return (select coalesce(json_agg(json_build_object('id', x.id, 'title', x.flight ->> 'title', 'when', x.flight ->> 'when',
      'from', x.flight ->> 'from', 'to', x.flight ->> 'to') order by x.off), '[]'::json)
    from (
      select m.id, m.flight, abs(extract(epoch from (m.flight ->> 'when')::timestamptz - now())) as off
      from public.efb_crew_messages m
      where m.room = 'flights' and m.flight is not null and m.created_at > now() - interval '91 days'
        and public.efb_crew_on_flight(uid, m.id)
      order by off limit 5) x);
end $$;

-- Your aircraft's place on a group flight you're on ('place': lat, lon, alt, track, gs, ground; null stops sharing),
-- and everyone else's there from the last minute. Only people on the flight can ask, and nobody blocked either way shows.
create or replace function public.efb_crew_sky_share(flight_id bigint, place jsonb) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := public.efb_crew_ready();
  la double precision;
  lo double precision;
begin
  if uid is null then return json_build_object('ok', false, 'code', 'off', 'error', 'Join Crew Room first.'); end if;
  delete from public.efb_crew_sky where at < now() - interval '10 minutes';
  if not public.efb_crew_on_flight(uid, flight_id) then
    delete from public.efb_crew_sky where user_id = uid;
    return json_build_object('ok', false, 'code', 'off', 'error', 'That flight isn''t on now.');
  end if;
  if place is null or jsonb_typeof(place) <> 'object' then
    delete from public.efb_crew_sky where user_id = uid;
  else
    begin
      la := (place ->> 'lat')::double precision;
      lo := (place ->> 'lon')::double precision;
      if la is null or lo is null or not (la between -90 and 90) or not (lo between -180 and 180) then raise exception 'place'; end if;
      insert into public.efb_crew_sky as s (user_id, message_id, lat, lon, alt_ft, track, gs_kt, on_ground, at)
        values (uid, flight_id, la, lo,
          least(greatest(coalesce((place ->> 'alt')::numeric, 0), -2000), 100000)::integer,
          mod(least(greatest(coalesce((place ->> 'track')::numeric, 0), 0), 360)::integer, 360),
          least(greatest(coalesce((place ->> 'gs')::numeric, 0), 0), 3000)::smallint,
          coalesce((place ->> 'ground')::boolean, false), now())
        on conflict (user_id) do update set message_id = excluded.message_id, lat = excluded.lat, lon = excluded.lon,
          alt_ft = excluded.alt_ft, track = excluded.track, gs_kt = excluded.gs_kt, on_ground = excluded.on_ground, at = now();
    exception when others then return json_build_object('ok', false, 'code', 'place', 'error', 'That isn''t a place.');
    end;
  end if;
  return json_build_object('ok', true, 'people', (select coalesce(json_agg(x order by x.name), '[]'::json) from (
    select p.name, s.lat, s.lon, s.alt_ft as alt, s.track, s.gs_kt as gs, s.on_ground as ground,
      round(extract(epoch from now() - s.at)::numeric, 1) as age
    from public.efb_crew_sky s join public.efb_crew_people p on p.user_id = s.user_id
    where s.message_id = flight_id and s.user_id <> uid and s.at > now() - interval '1 minute' and p.banned_at is null
      and public.efb_crew_on_flight(s.user_id, flight_id)
      and not exists (select 1 from public.efb_crew_blocks b where (b.blocker, b.blocked) in ((uid, s.user_id), (s.user_id, uid)))
    limit 50) x));
end $$;
revoke all on function public.efb_crew_on_flight(uuid, bigint) from public, anon, authenticated;
revoke all on function public.efb_crew_sky_flights() from public, anon;
revoke all on function public.efb_crew_sky_share(bigint, jsonb) from public, anon;
grant execute on function public.efb_crew_sky_flights(), public.efb_crew_sky_share(bigint, jsonb) to authenticated;

-- Push notifications: devices and the outbox.
create table if not exists public.efb_push_devices (
  token text primary key check (char_length(token) between 20 and 200),
  user_id uuid not null references auth.users (id) on delete cascade,
  muted text[] not null default '{}',
  updated_at timestamptz not null default now()
);
create index if not exists efb_push_devices_user on public.efb_push_devices (user_id);
create table if not exists public.efb_push_outbox (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  actor uuid not null references auth.users (id) on delete cascade,
  kind text not null,
  title text not null,
  body text not null,
  link text not null,
  thread text not null,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists efb_push_outbox_actor on public.efb_push_outbox (actor, sent_at, created_at);
create index if not exists efb_push_outbox_user on public.efb_push_outbox (user_id);
alter table public.efb_push_devices enable row level security;
alter table public.efb_push_outbox enable row level security;
revoke all on public.efb_push_devices, public.efb_push_outbox from anon, authenticated;

-- This device's token for the signed-in account (moved over if it was another account's), and what it's turned off.
create or replace function public.efb_push_register(device_token text, muted_kinds text[]) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  if device_token is null or device_token !~ '^[0-9a-fA-F]{20,200}$' then return json_build_object('ok', false); end if;
  insert into public.efb_push_devices (token, user_id, muted, updated_at)
    values (lower(device_token), uid, coalesce(muted_kinds, '{}'), now())
    on conflict (token) do update set user_id = uid, muted = coalesce(muted_kinds, '{}'), updated_at = now();
  -- At most 10 devices an account: the oldest go.
  delete from public.efb_push_devices d where d.user_id = uid and d.token not in
    (select token from public.efb_push_devices where user_id = uid order by updated_at desc limit 10);
  return json_build_object('ok', true);
end $$;

-- Signing out on a device: its pushes stop.
create or replace function public.efb_push_forget(device_token text) returns json
  language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  delete from public.efb_push_devices where token = lower(coalesce(device_token, '')) and user_id = auth.uid();
  return json_build_object('ok', true);
end $$;

-- Writes a push for someone (by the triggers below), unless they've blocked the one causing it.
create or replace function public.efb_push_queue(to_user uuid, by_user uuid, push_kind text, push_title text, push_body text,
  push_link text, push_thread text) returns void
  language plpgsql security definer set search_path = '' as $$
begin
  if to_user is null or by_user is null or to_user = by_user then return; end if;
  if exists (select 1 from public.efb_crew_blocks where blocker = to_user and blocked = by_user) then return; end if;
  if not exists (select 1 from public.efb_push_devices where user_id = to_user) then return; end if;
  insert into public.efb_push_outbox (user_id, actor, kind, title, body, link, thread)
    values (to_user, by_user, push_kind, left(push_title, 80), left(push_body, 180), push_link, push_thread);
  delete from public.efb_push_outbox where created_at < now() - interval '2 days';
end $$;

create or replace function public.efb_push_name(who uuid) returns text
  language sql stable security definer set search_path = '' as $$
  select coalesce((select name from public.efb_crew_people where user_id = who), 'A pilot')
$$;

-- A friend request, and a request accepted.
create or replace function public.efb_push_on_friend() returns trigger
  language plpgsql security definer set search_path = '' as $$
declare
  asker uuid := new.asked_by;
  other uuid := case when new.a = new.asked_by then new.b else new.a end;
begin
  if tg_op = 'INSERT' and new.accepted_at is null then
    perform public.efb_push_queue(other, asker, 'friends', 'Friend request',
      public.efb_push_name(asker) || ' would like to be friends in Crew Room.', '/crew?sheet=friends', 'crew-friends');
  elsif tg_op = 'UPDATE' and old.accepted_at is null and new.accepted_at is not null then
    perform public.efb_push_queue(asker, other, 'friends', 'Friend request accepted',
      public.efb_push_name(other) || ' is now your friend in Crew Room.', '/crew?sheet=friends', 'crew-friends');
  end if;
  return new;
end $$;
drop trigger if exists efb_push_friend on public.efb_crew_friends;
create trigger efb_push_friend after insert or update on public.efb_crew_friends
  for each row execute function public.efb_push_on_friend();

-- A message in one of your chats (one-to-one or a group): to everyone else in it.
create or replace function public.efb_push_on_message() returns trigger
  language plpgsql security definer set search_path = '' as $$
declare
  g public.efb_crew_groups;
  who text;
  k record;
begin
  if new.group_id is null then return new; end if;
  select * into g from public.efb_crew_groups where id = new.group_id;
  if g.id is null then return new; end if;
  who := public.efb_push_name(new.user_id);
  for k in select user_id from public.efb_crew_members where group_id = new.group_id and user_id <> new.user_id loop
    perform public.efb_push_queue(k.user_id, new.user_id, 'messages',
      case when g.direct then who else coalesce(nullif(g.name, ''), 'Group chat') end,
      case when g.direct then new.body else who || ': ' || new.body end,
      '/crew?c=g' || new.group_id, 'crew-g' || new.group_id);
  end loop;
  return new;
end $$;
drop trigger if exists efb_push_message on public.efb_crew_messages;
create trigger efb_push_message after insert on public.efb_crew_messages
  for each row execute function public.efb_push_on_message();

-- Someone in on your group flight.
create or replace function public.efb_push_on_going() returns trigger
  language plpgsql security definer set search_path = '' as $$
declare
  m public.efb_crew_messages;
begin
  select * into m from public.efb_crew_messages where id = new.message_id;
  if m.id is null or m.flight is null then return new; end if;
  perform public.efb_push_queue(m.user_id, new.user_id, 'flights', 'Group flight',
    public.efb_push_name(new.user_id) || ' is in for ' || coalesce(m.flight ->> 'title', 'your flight') || '.',
    '/crew?c=flights', 'crew-flight-' || m.id);
  return new;
end $$;
drop trigger if exists efb_push_going on public.efb_crew_going;
create trigger efb_push_going after insert on public.efb_crew_going
  for each row execute function public.efb_push_on_going();

-- For the sender, as the account that caused them: its unsent pushes (from the last 10 minutes) and the devices to
-- send each to (not those that have turned that kind off), marked sent as they're handed over.
create or replace function public.efb_push_take() returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  out json;
begin
  if uid is null or public.efb_email_hash() is null then raise exception 'Sign in first'; end if;
  with taken as (
    update public.efb_push_outbox o set sent_at = now()
    where o.id in (select id from public.efb_push_outbox where actor = uid and sent_at is null
      and created_at > now() - interval '10 minutes' order by id limit 100)
    returning o.*)
  select coalesce(json_agg(json_build_object('token', d.token, 'kind', t.kind, 'title', t.title, 'body', t.body,
      'link', t.link, 'thread', t.thread)), '[]'::json) into out
  from taken t join public.efb_push_devices d on d.user_id = t.user_id and not (t.kind = any (d.muted));
  return out;
end $$;

-- Devices Apple says are gone (the app deleted): the sender drops them. Only devices of people the sender has just
-- sent to (or its own), so no one can switch off someone else's notifications with a device's token.
create or replace function public.efb_push_drop(device_tokens text[]) returns json
  language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null then raise exception 'Sign in first'; end if;
  delete from public.efb_push_devices d where d.token = any (device_tokens)
    and (d.user_id = uid or exists (select 1 from public.efb_push_outbox o where o.actor = uid and o.user_id = d.user_id
      and o.sent_at > now() - interval '1 hour'));
  return json_build_object('ok', true);
end $$;

revoke all on function public.efb_push_queue(uuid, uuid, text, text, text, text, text) from public, anon, authenticated;
revoke all on function public.efb_push_name(uuid) from public, anon, authenticated;
revoke all on function public.efb_push_on_friend() from public, anon, authenticated;
revoke all on function public.efb_push_on_message() from public, anon, authenticated;
revoke all on function public.efb_push_on_going() from public, anon, authenticated;
revoke all on function public.efb_push_register(text, text[]) from public, anon;
revoke all on function public.efb_push_forget(text) from public, anon;
revoke all on function public.efb_push_take() from public, anon;
revoke all on function public.efb_push_drop(text[]) from public, anon;
grant execute on function public.efb_push_register(text, text[]), public.efb_push_forget(text), public.efb_push_take(),
  public.efb_push_drop(text[]) to authenticated;

create or replace function public.efb_setup_version() returns text
  language sql immutable set search_path = '' as $$ select 'fca4dc50fd205155'::text $$;
grant execute on function public.efb_setup_version() to anon, authenticated;
