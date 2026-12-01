-- =====================================================================
-- Quiz Board v2 — schema, security rules (RLS) and functions
-- Run this whole file once in Supabase → SQL Editor → New query → Run.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- profiles (one per login) ----------
create table if not exists public.profiles (
  id           uuid primary key references auth.users(id) on delete cascade,
  username     text not null unique check (username ~ '^[a-z0-9_]{3,20}$'),
  display_name text not null check (char_length(display_name) between 1 and 40),
  is_admin     boolean not null default false,
  created_at   timestamptz not null default now()
);

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, username, display_name)
  values (new.id,
          lower(trim(new.raw_user_meta_data->>'username')),
          trim(coalesce(new.raw_user_meta_data->>'display_name', new.raw_user_meta_data->>'username')));
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select is_admin from public.profiles where id = auth.uid()), false)
$$;

-- ---------- folders & files ----------
create table if not exists public.nodes (
  id         text primary key default ('n_' || substr(md5(random()::text || clock_timestamp()::text), 1, 10)),
  parent_id  text references public.nodes(id) on delete cascade,
  type       text not null check (type in ('folder','file')),
  name       text not null check (char_length(name) between 1 and 80),
  bank_type  text check (bank_type in ('mcq','cloze')),
  qcount     int,
  created_at timestamptz not null default now()
);
create index if not exists nodes_parent_idx on public.nodes(parent_id);

-- the uploaded JSON of a file (admin only — users never read this)
create table if not exists public.banks (
  file_id  text primary key references public.nodes(id) on delete cascade,
  type     text not null check (type in ('mcq','cloze')),
  data     jsonb not null,
  saved_at timestamptz not null default now()
);

-- ---------- quizzes ----------
create table if not exists public.quizzes (
  code           text primary key check (code ~ '^[A-Z0-9]{4,12}$'),
  name           text not null,
  file_id        text references public.nodes(id) on delete set null,
  type           text not null check (type in ('mcq','cloze')),
  count          int  not null,
  time_limit_min int  check (time_limit_min is null or time_limit_min > 0),
  neg_marking    numeric not null default 0 check (neg_marking >= 0 and neg_marking <= 5),
  is_live        boolean not null default false,
  live_at        timestamptz,
  created_at     timestamptz not null default now()
);
create index if not exists quizzes_file_idx on public.quizzes(file_id);
create index if not exists quizzes_live_idx on public.quizzes(is_live) where is_live;

-- the questions WITH answers (admin only; users get answers only after they submit)
create table if not exists public.quiz_content (
  code    text primary key references public.quizzes(code) on delete cascade,
  content jsonb not null
);

-- ---------- attempts ----------
create table if not exists public.attempts (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references auth.users(id) on delete cascade,
  quiz_code    text not null,                 -- no FK on purpose: history survives if admin deletes the quiz
  quiz_name    text not null,
  file_id      text,
  score        numeric not null,
  correct      int not null,
  wrong        int not null,
  total        int not null,
  pct          int not null,
  neg          numeric not null default 0,
  time_taken   int,
  submitted_at timestamptz not null default now()
);
create index if not exists attempts_quiz_idx on public.attempts(quiz_code);
create index if not exists attempts_user_idx on public.attempts(user_id, submitted_at desc);

create table if not exists public.practice_attempts (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references auth.users(id) on delete cascade,
  quiz_code    text,                          -- null when practised straight from bookmarks
  quiz_name    text not null,
  file_id      text,
  mode         text,
  score        numeric not null,
  correct      int not null,
  wrong        int not null,
  total        int not null,
  pct          int not null,
  time_taken   int,
  submitted_at timestamptz not null default now()
);
create index if not exists practice_quiz_idx on public.practice_attempts(quiz_code);
create index if not exists practice_user_idx on public.practice_attempts(user_id, submitted_at desc);

-- ---------- bookmarks & "already seen" questions ----------
create table if not exists public.bookmarks (
  user_id       uuid not null default auth.uid() references auth.users(id) on delete cascade,
  file_id       text not null,
  qid           text not null,
  file_name     text,
  question      text not null,
  options       jsonb not null,
  correct_index int not null,
  explanation   text,
  added_at      timestamptz not null default now(),
  primary key (user_id, file_id, qid)
);

create table if not exists public.seen (
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  file_id text not null,
  qid     text not null,
  primary key (user_id, file_id, qid)
);

-- =====================================================================
-- Row level security: who may read / write what
-- =====================================================================
alter table public.profiles          enable row level security;
alter table public.nodes             enable row level security;
alter table public.banks             enable row level security;
alter table public.quizzes           enable row level security;
alter table public.quiz_content      enable row level security;
alter table public.attempts          enable row level security;
alter table public.practice_attempts enable row level security;
alter table public.bookmarks         enable row level security;
alter table public.seen              enable row level security;

drop policy if exists profiles_read   on public.profiles;
drop policy if exists profiles_update on public.profiles;
create policy profiles_read   on public.profiles for select to authenticated using (true);
create policy profiles_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists nodes_read  on public.nodes;
drop policy if exists nodes_admin on public.nodes;
create policy nodes_read  on public.nodes for select to authenticated using (true);
create policy nodes_admin on public.nodes for all    to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists banks_admin on public.banks;
create policy banks_admin on public.banks for all to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists quizzes_read  on public.quizzes;
drop policy if exists quizzes_admin on public.quizzes;
create policy quizzes_read  on public.quizzes for select to authenticated using (true);
create policy quizzes_admin on public.quizzes for all    to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists content_admin on public.quiz_content;
create policy content_admin on public.quiz_content for all to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists attempts_read on public.attempts;
create policy attempts_read on public.attempts for select to authenticated using (user_id = auth.uid() or public.is_admin());

drop policy if exists practice_read on public.practice_attempts;
create policy practice_read on public.practice_attempts for select to authenticated using (user_id = auth.uid() or public.is_admin());

drop policy if exists bookmarks_own on public.bookmarks;
create policy bookmarks_own on public.bookmarks for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists seen_own on public.seen;
create policy seen_own on public.seen for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- table privileges: nobody anonymous touches anything; users can only change what policies allow
revoke all on all tables in schema public from anon;
revoke all on all tables in schema public from authenticated;
grant select on public.profiles, public.nodes, public.quizzes to authenticated;
grant update (display_name) on public.profiles to authenticated;      -- a user can never make themselves admin
grant insert, update, delete on public.nodes, public.quizzes to authenticated;   -- RLS limits these to admins
grant select, insert, update, delete on public.banks, public.quiz_content to authenticated;  -- admins only (RLS)
grant select on public.attempts, public.practice_attempts to authenticated;       -- own rows (or admin)
grant select, insert, update, delete on public.bookmarks, public.seen to authenticated;     -- own rows

-- =====================================================================
-- Functions (run on the server, so scores can't be faked)
-- =====================================================================

-- quiz for taking: questions and options only — NO answers, NO explanations
create or replace function public.get_quiz(p_code text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare q public.quizzes; c jsonb; stripped jsonb;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  select * into q from public.quizzes where code = upper(trim(p_code));
  if not found then return null; end if;
  select content into c from public.quiz_content where code = q.code;
  if q.type = 'mcq' then
    select coalesce(jsonb_agg(jsonb_build_object('question', e->'question', 'options', e->'options') order by ord), '[]')
      into stripped from jsonb_array_elements(c->'questions') with ordinality as t(e, ord);
    return jsonb_build_object('id', q.code, 'name', q.name, 'type', q.type, 'chapterId', q.file_id, 'count', q.count,
      'timeLimitMinutes', q.time_limit_min, 'negMarking', q.neg_marking, 'questions', stripped);
  else
    select coalesce(jsonb_agg(jsonb_build_object('options', e->'options') order by ord), '[]')
      into stripped from jsonb_array_elements(c->'blanks') with ordinality as t(e, ord);
    return jsonb_build_object('id', q.code, 'name', q.name, 'type', q.type, 'chapterId', q.file_id, 'count', q.count,
      'timeLimitMinutes', q.time_limit_min, 'negMarking', q.neg_marking, 'passage', c->'passage', 'blanks', stripped);
  end if;
end $$;

-- submit answers: p_answers = {"<original question index>": <original option index>}
create or replace function public.submit_attempt(
  p_code text, p_answers jsonb, p_time int,
  p_indices int[] default null, p_practice boolean default false,
  p_mode text default null, p_qids jsonb default null
) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  q public.quizzes; c jsonb; items jsonb; n int; idx int[]; i int;
  v_correct int := 0; v_wrong int := 0; v_total int; v_neg numeric; v_marks numeric; v_pct int; v_time int;
  ans jsonb; v_id uuid := gen_random_uuid(); v_now timestamptz := now(); v_review jsonb;
begin
  if v_uid is null then raise exception 'not logged in'; end if;
  select * into q from public.quizzes where code = upper(trim(p_code));
  if not found then raise exception 'quiz not found'; end if;
  select content into c from public.quiz_content where code = q.code;
  items := case when q.type = 'mcq' then c->'questions' else c->'blanks' end;
  n := jsonb_array_length(items);

  if p_practice and p_indices is not null then
    idx := p_indices;
    if cardinality(idx) = 0 or cardinality(idx) > n then raise exception 'bad question set'; end if;
    if (select count(distinct x) from unnest(idx) x) <> cardinality(idx) then raise exception 'bad question set'; end if;
    if exists (select 1 from unnest(idx) x where x < 0 or x >= n) then raise exception 'bad question set'; end if;
  else
    idx := array(select generate_series(0, n - 1));
  end if;
  v_total := cardinality(idx);

  foreach i in array idx loop
    ans := p_answers -> (i::text);
    if ans is not null and jsonb_typeof(ans) = 'number' then
      if (ans #>> '{}')::int = (items -> i ->> 'correctIndex')::int then v_correct := v_correct + 1;
      else v_wrong := v_wrong + 1; end if;
    end if;
  end loop;

  v_neg   := case when p_practice then 0 else q.neg_marking end;
  v_marks := round(v_correct - v_wrong * v_neg, 2);
  v_pct   := case when v_total > 0 then round(v_marks / v_total * 100) else 0 end;
  v_time  := greatest(0, coalesce(p_time, 0));
  if q.time_limit_min is not null then v_time := least(v_time, q.time_limit_min * 60); end if;

  if p_practice then
    insert into public.practice_attempts(id, user_id, quiz_code, quiz_name, file_id, mode, score, correct, wrong, total, pct, time_taken, submitted_at)
    values (v_id, v_uid, q.code, q.name, q.file_id, p_mode, v_marks, v_correct, v_wrong, v_total, v_pct, v_time, v_now);
  else
    insert into public.attempts(id, user_id, quiz_code, quiz_name, file_id, score, correct, wrong, total, pct, neg, time_taken, submitted_at)
    values (v_id, v_uid, q.code, q.name, q.file_id, v_marks, v_correct, v_wrong, v_total, v_pct, v_neg, v_time, v_now);
  end if;

  if p_qids is not null and q.file_id is not null and jsonb_typeof(p_qids) = 'array' and jsonb_array_length(p_qids) <= 500 then
    insert into public.seen(user_id, file_id, qid)
    select v_uid, q.file_id, x from jsonb_array_elements_text(p_qids) x
    on conflict do nothing;
  end if;

  -- answers are revealed only for the questions that were actually in this attempt
  select jsonb_object_agg(x::text, jsonb_build_object('correctIndex', (items -> x ->> 'correctIndex')::int,
                                                       'explanation', coalesce(items -> x ->> 'explanation', '')))
    into v_review from unnest(idx) x;

  return jsonb_build_object(
    'attempt', jsonb_build_object('id', v_id, 'score', v_marks, 'correct', v_correct, 'wrong', v_wrong,
        'skipped', v_total - v_correct - v_wrong, 'total', v_total, 'pct', v_pct, 'neg', v_neg,
        'timeTaken', v_time, 'submittedAt', (extract(epoch from v_now) * 1000)::bigint),
    'review', coalesce(v_review, '{}'::jsonb));
end $$;

-- practice straight from bookmarks (no quiz code): the phone scores it, we only keep a record
create or replace function public.record_practice(
  p_file_id text, p_name text, p_correct int, p_wrong int, p_total int, p_time int, p_mode text,
  p_qids jsonb default null, p_quiz_code text default null
) returns void language plpgsql security definer set search_path = public as $$
declare v_uid uuid := auth.uid(); v_marks numeric; z public.quizzes; v_name text; v_file text;
begin
  if v_uid is null then raise exception 'not logged in'; end if;
  if p_total < 1 or p_total > 300 or p_correct < 0 or p_wrong < 0 or p_correct + p_wrong > p_total then raise exception 'bad numbers'; end if;
  v_name := left(coalesce(p_name,'Practice'), 80); v_file := p_file_id;
  if p_quiz_code is not null then
    select * into z from public.quizzes where code = upper(trim(p_quiz_code));
    if found then v_name := z.name; v_file := coalesce(z.file_id, p_file_id); else p_quiz_code := null; end if;
  end if;
  v_marks := p_correct;
  insert into public.practice_attempts(user_id, quiz_code, quiz_name, file_id, mode, score, correct, wrong, total, pct, time_taken)
  values (v_uid, upper(trim(p_quiz_code)), v_name, v_file, p_mode, v_marks, p_correct, p_wrong, p_total,
          round(v_marks / p_total * 100), greatest(0, coalesce(p_time,0)));
  if p_qids is not null and v_file is not null and jsonb_typeof(p_qids) = 'array' and jsonb_array_length(p_qids) <= 500 then
    insert into public.seen(user_id, file_id, qid)
    select v_uid, v_file, x from jsonb_array_elements_text(p_qids) x on conflict do nothing;
  end if;
end $$;

-- leaderboard: each player's best attempt (ranked) + latest practice round per player
create or replace function public.leaderboard(p_code text) returns jsonb
language sql stable security definer set search_path = public as $$
  with best as (
    select distinct on (a.user_id) a.*
    from public.attempts a where a.quiz_code = upper(trim(p_code))
    order by a.user_id, a.score desc, a.time_taken asc nulls last, a.submitted_at asc
  ), ranked as (
    select b.*, p.username, p.display_name,
           row_number() over (order by b.score desc, b.time_taken asc nulls last, b.submitted_at asc) rn
    from best b join public.profiles p on p.id = b.user_id
  ), prac as (
    select distinct on (pa.user_id) pa.*, p.username, p.display_name
    from public.practice_attempts pa join public.profiles p on p.id = pa.user_id
    where pa.quiz_code = upper(trim(p_code))
    order by pa.user_id, pa.submitted_at desc
  )
  select jsonb_build_object(
    'attempts', coalesce((select jsonb_agg(jsonb_build_object(
        'id', id, 'userKey', username, 'userName', display_name, 'score', score, 'correct', correct, 'wrong', wrong,
        'neg', neg, 'total', total, 'pct', pct, 'timeTaken', time_taken,
        'submittedAt', (extract(epoch from submitted_at) * 1000)::bigint) order by rn) from ranked), '[]'::jsonb),
    'practiceAttempts', coalesce((select jsonb_agg(jsonb_build_object(
        'id', id, 'userKey', username, 'userName', display_name, 'mode', mode, 'score', score, 'correct', correct,
        'wrong', wrong, 'total', total, 'pct', pct, 'timeTaken', time_taken,
        'submittedAt', (extract(epoch from submitted_at) * 1000)::bigint) order by submitted_at desc) from prac), '[]'::jsonb)
  )
$$;

-- profile: numbers + per-day activity (attempts and practice both count)
create or replace function public.my_overview(p_tz text default 'Asia/Kolkata') returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'attempts', (select count(*) from public.attempts where user_id = auth.uid()),
    'avgPct',   coalesce((select round(avg(pct)) from public.attempts where user_id = auth.uid()), 0),
    'bestPct',  coalesce((select max(pct) from public.attempts where user_id = auth.uid()), 0),
    'days', coalesce((select jsonb_object_agg(d, n) from (
        select to_char(submitted_at at time zone p_tz, 'YYYY-MM-DD') d, count(*) n from (
          select submitted_at from public.attempts where user_id = auth.uid()
          union all select submitted_at from public.practice_attempts where user_id = auth.uid()) u
        group by 1) x), '{}'::jsonb)
  )
$$;

-- every quiz the user attempted, grouped, with their best score and rank
create or replace function public.my_quiz_groups(p_limit int default 500, p_offset int default 0) returns jsonb
language sql stable security definer set search_path = public as $$
  with mine as (
    select a.*,
           row_number() over (partition by a.quiz_code order by a.score desc, a.time_taken asc nulls last, a.submitted_at asc) r_best,
           row_number() over (partition by a.quiz_code order by a.submitted_at desc) r_last,
           count(*) over (partition by a.quiz_code) n
    from public.attempts a where a.user_id = auth.uid()
  ), g as (
    select m.quiz_code, m.n,
           max(m.submitted_at) filter (where r_last = 1) last_at,
           max(m.quiz_name)    filter (where r_last = 1) last_name,
           max(m.file_id)      filter (where r_last = 1) file_id,
           (jsonb_agg(jsonb_build_object('score', m.score, 'correct', m.correct, 'wrong', m.wrong, 'total', m.total, 'pct', m.pct,
              'timeTaken', m.time_taken, 'submittedAt', (extract(epoch from m.submitted_at)*1000)::bigint))
              filter (where r_best = 1)) -> 0 as best
    from mine m group by m.quiz_code, m.n
  ), lim as (
    select * from g order by last_at desc limit greatest(p_limit,1) offset greatest(p_offset,0)
  ), rk as (
    select quiz_code, user_id, row_number() over (partition by quiz_code order by score desc, time_taken asc nulls last, submitted_at asc) rn
    from (select distinct on (quiz_code, user_id) * from public.attempts
          where quiz_code in (select quiz_code from lim)
          order by quiz_code, user_id, score desc, time_taken asc nulls last, submitted_at asc) bst
  ), pl as (
    select quiz_code, count(*) players from rk group by quiz_code
  )
  select coalesce(jsonb_agg(jsonb_build_object(
      'id', lim.quiz_code, 'name', lim.last_name, 'fileId', lim.file_id, 'n', lim.n,
      'lastAt', (extract(epoch from lim.last_at)*1000)::bigint, 'best', lim.best,
      'rank', (select rn from rk where rk.quiz_code = lim.quiz_code and rk.user_id = auth.uid()),
      'players', (select players from pl where pl.quiz_code = lim.quiz_code),
      'exists', exists (select 1 from public.quizzes z where z.code = lim.quiz_code)
    ) order by lim.last_at desc), '[]'::jsonb)
  from lim
$$;

create or replace function public.my_quiz_count() returns int
language sql stable security definer set search_path = public as $$
  select count(distinct quiz_code)::int from public.attempts where user_id = auth.uid()
$$;

create or replace function public.my_attempts(p_code text) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'score', score, 'correct', correct, 'wrong', wrong, 'total', total, 'pct', pct,
      'timeTaken', time_taken, 'submittedAt', (extract(epoch from submitted_at)*1000)::bigint) order by submitted_at desc), '[]'::jsonb)
  from (select * from public.attempts where user_id = auth.uid() and quiz_code = upper(trim(p_code)) order by submitted_at desc limit 100) x
$$;

-- practice rounds grouped per quiz (or per file when it came from bookmarks)
create or replace function public.my_practice_groups(p_limit int default 100) returns jsonb
language sql stable security definer set search_path = public as $$
  with r as (
    select pa.*, coalesce(pa.quiz_code, 'f:' || coalesce(pa.file_id, '')) gkey,
           row_number() over (partition by coalesce(pa.quiz_code, 'f:' || coalesce(pa.file_id, '')) order by pa.submitted_at desc) rn
    from public.practice_attempts pa where pa.user_id = auth.uid()
  ), grp as (
    select gkey, count(*) n, max(submitted_at) last_at
    from r group by gkey order by max(submitted_at) desc limit greatest(p_limit,1)
  )
  select coalesce(jsonb_agg(jsonb_build_object(
      'key', grp.gkey, 'id', (select quiz_code from r where r.gkey = grp.gkey limit 1), 'n', grp.n,
      'name', (select quiz_name from r where r.gkey = grp.gkey and rn = 1),
      'fileId', (select file_id from r where r.gkey = grp.gkey and rn = 1),
      'rounds', (select jsonb_agg(jsonb_build_object('score', score, 'correct', correct, 'wrong', wrong, 'total', total, 'pct', pct,
                  'timeTaken', time_taken, 'submittedAt', (extract(epoch from submitted_at)*1000)::bigint) order by submitted_at desc)
                 from r where r.gkey = grp.gkey and rn <= 30)
    ) order by grp.last_at desc), '[]'::jsonb) from grp
$$;

-- live quizzes on the "Take a quiz" screen, with your own best score on each (one call)
create or replace function public.live_board() returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object(
    'id', q.code, 'name', q.name, 'type', q.type, 'count', q.count, 'fileId', q.file_id,
    'timeLimitMinutes', q.time_limit_min, 'negMarking', q.neg_marking,
    'liveAt', (extract(epoch from q.live_at) * 1000)::bigint,
    'mine', (select jsonb_build_object('score', a.score, 'total', a.total, 'timeTaken', a.time_taken)
             from public.attempts a where a.quiz_code = q.code and a.user_id = auth.uid()
             order by a.score desc, a.time_taken asc nulls last, a.submitted_at asc limit 1)
  ) order by q.live_at desc nulls last), '[]'::jsonb)
  from public.quizzes q where q.is_live
$$;

-- admin: set a new password for a user (no email system needed)
create or replace function public.admin_reset_password(p_username text, p_password text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid;
begin
  if not public.is_admin() then raise exception 'admins only'; end if;
  if char_length(coalesce(p_password,'')) < 6 then raise exception 'password must be at least 6 characters'; end if;
  select id into v_id from public.profiles where username = lower(trim(p_username));
  if v_id is null then raise exception 'no such user'; end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now() where id = v_id;
end $$;

-- admin: list of users (for the admin screen)
create or replace function public.admin_users() returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'admins only'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('username', username, 'name', display_name, 'admin', is_admin,
      'createdAt', (extract(epoch from created_at)*1000)::bigint) order by created_at) from public.profiles), '[]'::jsonb);
end $$;

-- functions: only logged-in users may call them
revoke execute on all functions in schema public from public, anon;
grant  execute on all functions in schema public to authenticated;
revoke execute on function public.handle_new_user() from authenticated;
# Quiz Board v2 — Setup (10 min, ek baar)

## 1. Naya Supabase project
1. supabase.com → **New project** → Region: **Mumbai (ap-south-1)** → ek strong database password do → Create.
2. Project ready hone tak 1–2 min wait.

## 2. Email confirmation OFF (zaroori)
**Authentication → Sign In / Providers → Email** → **"Confirm email" ko OFF** karo → Save.
(Username hidden email `username@quizboard.app` banta hai, isliye confirmation mail nahi ja sakti.)

## 3. SQL chalao
**SQL Editor → New query** → `schema.sql` ka poora content paste → **Run**. "Success" aana chahiye. (Dobara chalane se kuch nahi bigadta.)

## 4. URL + key file me daalo
**Project Settings → API** se copy karo:
- **Project URL**
- **anon public key**

`index.html` me sabse upar ye 2 lines dhundo aur paste karo:
```js
const SUPABASE_URL = 'PASTE_YOUR_SUPABASE_URL_HERE';
const SUPABASE_ANON_KEY = 'PASTE_YOUR_SUPABASE_ANON_KEY_HERE';
```
(anon key public hoti hai — safe hai, security RLS rules se aati hai.)

## 5. Deploy
Vercel pe `index.html`, `sw.js`, `manifest.json` aur icons (png) upload/redeploy karo. `schema.sql` aur `SETUP.md` deploy karne ki zaroorat nahi.

## 6. Apna admin account banao
1. App kholo → **Open Profile → Sign up** → username (a-z, 0-9, _ ; 3–20) + display name + password (min 6).
2. Supabase **SQL Editor** me chalao (apna username daalo):
```sql
update profiles set is_admin = true where username = 'rohit';
```
3. App refresh karo → footer me **⚙ Admin** dikhega. Sirf admin accounts ko dikhta hai; PIN nahi hai, asli login hai.

## 7. Purana data (quizzes/files) lana
Admin → **♻️ Restore** → purani v1 backup file choose karo. Folders, files, JSON banks, quizzes aur live flags aa jayenge.
Purane attempts / history / ranks / accounts **nahi** aate (sab fresh).

## Password bhool gaya?
- Admin: Admin screen → **🔑 Reset Password**.
- Admin khud bhoole: SQL Editor me
```sql
update auth.users set encrypted_password = extensions.crypt('naya_password', extensions.gen_salt('bf'))
where email = 'rohit@quizboard.app';
```

## Kya badla (short)
- Real login (Supabase Auth), admin = account flag, koi shared PIN nahi.
- Answers server pe hi rehte hain jab tak submit na ho; marks server calculate karta hai.
- Har table pe Row Level Security: koi kisi aur ki history nahi dekh sakta, user khud ko admin nahi bana sakta.
- Data chhote tukdon me: sirf jo screen par chahiye wahi aata hai (profile, leaderboard, quiz alag-alag).
