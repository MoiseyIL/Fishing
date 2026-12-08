-- =====================================================================
--  Объекты 2026 / אתרים 2026 — база данных для Supabase
--  Вставьте ВЕСЬ этот файл в Supabase → SQL Editor → Run. Один раз.
--  (Повторный запуск безопасен — ничего не удаляет.)
-- =====================================================================

-- ---------- Таблицы ----------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  name text default '',
  phone text,
  role text not null default 'pending' check (role in ('director','worker','pending','blocked')),
  all_sites boolean not null default false,
  created_at timestamptz not null default now(),
  last_seen timestamptz
);

create table if not exists public.sites (
  id text primary key,
  num text not null,
  district text default '',
  name text not null,
  address text default '',
  planned int not null default 0,
  survey date,
  status text not null default 'pending' check (status in ('pending','progress','done')),
  notes text default '',
  archived boolean not null default false,
  archived_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.sites add column if not exists archived boolean not null default false;
alter table public.sites add column if not exists archived_at timestamptz;

create table if not exists public.invites (
  email text primary key,
  name text default '',
  phone text,
  all_sites boolean not null default false,
  site_ids text[] not null default '{}',
  invited_at timestamptz not null default now(),
  user_id uuid,
  joined_at timestamptz
);

create table if not exists public.site_access (
  user_id uuid references public.profiles(id) on delete cascade,
  site_id text references public.sites(id) on delete cascade,
  primary key (user_id, site_id)
);

create table if not exists public.points (
  id uuid primary key default gen_random_uuid(),
  site_id text not null references public.sites(id) on delete cascade,
  ord int not null default 0,
  point_no text default '',
  cable_no text default '',
  place text default '',
  status text not null default 'todo' check (status in ('todo','done','problem')),
  note text default '',
  updated_by uuid references public.profiles(id) on delete set null,
  updated_at timestamptz
);

create table if not exists public.reports (
  id uuid primary key default gen_random_uuid(),
  site_id text not null references public.sites(id) on delete cascade,
  user_id uuid references public.profiles(id) on delete set null default auth.uid(),
  work_date date not null default current_date,
  done_text text default '',
  cables text default '',
  problems text default '',
  created_at timestamptz not null default now()
);

create table if not exists public.photos (
  id uuid primary key default gen_random_uuid(),
  site_id text not null references public.sites(id) on delete cascade,
  point_id uuid references public.points(id) on delete set null,
  report_id uuid references public.reports(id) on delete set null,
  path text not null,
  user_id uuid references public.profiles(id) on delete set null default auth.uid(),
  created_at timestamptz not null default now()
);

create table if not exists public.visits (
  id bigserial primary key,
  site_id text not null references public.sites(id) on delete cascade,
  user_id uuid references public.profiles(id) on delete cascade default auth.uid(),
  kind text not null check (kind in ('open','in','out')),
  at timestamptz not null default now()
);
create index if not exists visits_at on public.visits(at desc);
create index if not exists points_site on public.points(site_id);

-- ---------- Помощники для правил доступа ----------
create or replace function public.is_director() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role = 'director' from profiles where id = auth.uid()), false)
$$;

create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role in ('director','worker') from profiles where id = auth.uid()), false)
$$;

create or replace function public.can_access(sid text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from profiles p
    where p.id = auth.uid()
      and (p.role = 'director'
           or (p.role = 'worker'
               and not coalesce((select s.archived from sites s where s.id = sid), false)
               and (p.all_sites
               or exists (select 1 from site_access a where a.user_id = p.id and a.site_id = sid))))
  )
$$;

-- отметка «был в программе» (рабочий не может сам менять свою роль)
create or replace function public.touch() returns void
language sql security definer set search_path = public as $$
  update profiles set last_seen = now() where id = auth.uid()
$$;

-- новый пользователь: приглашённый → рабочий; самый первый → директор; иначе → ждёт одобрения
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare inv invites%rowtype; has_inv boolean; r text;
begin
  select * into inv from invites where email = lower(new.email);
  has_inv := found;
  if has_inv then r := 'worker';
  elsif not exists (select 1 from profiles where role = 'director') then r := 'director';
  else r := 'pending';
  end if;
  insert into profiles (id, email, name, phone, role, all_sites)
  values (new.id, lower(new.email),
          coalesce(nullif(inv.name, ''), new.raw_user_meta_data->>'name', ''),
          inv.phone, r, coalesce(inv.all_sites, false));
  if has_inv then
    insert into site_access (user_id, site_id)
      select new.id, s from unnest(inv.site_ids) s where exists (select 1 from sites where id = s)
      on conflict do nothing;
    update invites set user_id = new.id, joined_at = now() where email = lower(new.email);
  end if;
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- Правила доступа (RLS) ----------
alter table public.profiles    enable row level security;
alter table public.sites       enable row level security;
alter table public.invites     enable row level security;
alter table public.site_access enable row level security;
alter table public.points      enable row level security;
alter table public.reports     enable row level security;
alter table public.photos      enable row level security;
alter table public.visits      enable row level security;

drop policy if exists p_profiles_sel on public.profiles;
create policy p_profiles_sel on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_member());
drop policy if exists p_profiles_upd on public.profiles;
create policy p_profiles_upd on public.profiles for update to authenticated
  using (public.is_director()) with check (public.is_director());
drop policy if exists p_profiles_del on public.profiles;
create policy p_profiles_del on public.profiles for delete to authenticated
  using (public.is_director() and id <> auth.uid());

-- объекты и исходные данные: видят те, у кого доступ; меняет только директор
drop policy if exists p_sites_sel on public.sites;
create policy p_sites_sel on public.sites for select to authenticated using (public.can_access(id));
drop policy if exists p_sites_dir on public.sites;
create policy p_sites_dir on public.sites for all to authenticated
  using (public.is_director()) with check (public.is_director());

drop policy if exists p_inv on public.invites;
create policy p_inv on public.invites for all to authenticated
  using (public.is_director()) with check (public.is_director());

drop policy if exists p_acc_sel on public.site_access;
create policy p_acc_sel on public.site_access for select to authenticated
  using (user_id = auth.uid() or public.is_director());
drop policy if exists p_acc_dir on public.site_access;
create policy p_acc_dir on public.site_access for all to authenticated
  using (public.is_director()) with check (public.is_director());

-- точки: рабочий заполняет (номер, кабель, статус); удаляет только директор
drop policy if exists p_pts_sel on public.points;
create policy p_pts_sel on public.points for select to authenticated using (public.can_access(site_id));
drop policy if exists p_pts_ins on public.points;
create policy p_pts_ins on public.points for insert to authenticated with check (public.can_access(site_id));
drop policy if exists p_pts_upd on public.points;
create policy p_pts_upd on public.points for update to authenticated
  using (public.can_access(site_id)) with check (public.can_access(site_id));
drop policy if exists p_pts_del on public.points;
create policy p_pts_del on public.points for delete to authenticated using (public.is_director());

-- отчёты: рабочий только добавляет свои; править/удалять — директор
drop policy if exists p_rep_sel on public.reports;
create policy p_rep_sel on public.reports for select to authenticated using (public.can_access(site_id));
drop policy if exists p_rep_ins on public.reports;
create policy p_rep_ins on public.reports for insert to authenticated
  with check (public.can_access(site_id) and user_id = auth.uid());
drop policy if exists p_rep_dir on public.reports;
create policy p_rep_dir on public.reports for update to authenticated
  using (public.is_director()) with check (public.is_director());
drop policy if exists p_rep_del on public.reports;
create policy p_rep_del on public.reports for delete to authenticated using (public.is_director());

drop policy if exists p_ph_sel on public.photos;
create policy p_ph_sel on public.photos for select to authenticated using (public.can_access(site_id));
drop policy if exists p_ph_ins on public.photos;
create policy p_ph_ins on public.photos for insert to authenticated
  with check (public.can_access(site_id) and user_id = auth.uid());
drop policy if exists p_ph_del on public.photos;
create policy p_ph_del on public.photos for delete to authenticated using (public.is_director());

drop policy if exists p_vis_sel on public.visits;
create policy p_vis_sel on public.visits for select to authenticated using (public.can_access(site_id));
drop policy if exists p_vis_ins on public.visits;
create policy p_vis_ins on public.visits for insert to authenticated
  with check (public.can_access(site_id) and user_id = auth.uid());

grant usage on schema public to authenticated;
grant select, insert, update, delete on all tables in schema public to authenticated;
grant usage, select on all sequences in schema public to authenticated;
grant execute on function public.touch(), public.is_director(), public.is_member(), public.can_access(text) to authenticated;

-- ---------- Хранилище фотографий ----------
insert into storage.buckets (id, name, public) values ('photos', 'photos', false)
  on conflict (id) do nothing;

drop policy if exists "photos_read" on storage.objects;
create policy "photos_read" on storage.objects for select to authenticated
  using (bucket_id = 'photos' and public.can_access(split_part(name, '/', 1)));
drop policy if exists "photos_upload" on storage.objects;
create policy "photos_upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'photos' and public.can_access(split_part(name, '/', 1)));
drop policy if exists "photos_delete" on storage.objects;
create policy "photos_delete" on storage.objects for delete to authenticated
  using (bucket_id = 'photos' and public.is_director());

-- Объекты НЕ добавляются здесь: директор загружает их файлом Excel в самой программе.
