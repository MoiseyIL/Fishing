-- =====================================================================
--  Объекты 2026 — обновление 3: директора, рабочие, журнал
--  Supabase → SQL Editor → вставить ВЕСЬ файл → Run. Один раз.
--  (Повторный запуск безопасен.)
--
--  • Директор добавляет других директоров (имя пользователя + пароль).
--  • Рабочие входят по отдельной ссылке, только вписав имя. Телефон
--    запоминается. Рабочий видит все работы, может только добавлять фото
--    и менять статус объекта и точек. Кто что делал — видит только директор.
--  • Журнал: база сама записывает все действия. Читать — только директор.
--    Изменить или удалить записи журнала не может никто.
-- =====================================================================

alter table public.profiles add column if not exists device text;

-- ---------- Настройки (секретная ссылка для рабочих) ----------
create table if not exists public.settings (
  key text primary key,
  value text not null
);
alter table public.settings enable row level security;
drop policy if exists p_settings_dir on public.settings;
create policy p_settings_dir on public.settings for all to authenticated
  using (public.is_director()) with check (public.is_director());
grant select, insert, update on public.settings to authenticated;
insert into public.settings (key, value)
  values ('worker_token', replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', ''))
  on conflict (key) do nothing;

-- ---------- Журнал ----------
create table if not exists public.audit_log (
  id bigserial primary key,
  at timestamptz not null default now(),
  actor uuid,
  actor_name text,
  actor_role text,
  device text,
  action text not null,
  site_id text,
  site_label text,
  details jsonb not null default '{}'::jsonb
);
create index if not exists audit_at on public.audit_log(at desc);
create index if not exists audit_site on public.audit_log(site_id);
alter table public.audit_log enable row level security;
drop policy if exists p_audit_sel on public.audit_log;
create policy p_audit_sel on public.audit_log for select to authenticated using (public.is_director());
-- писать в журнал можно только через функции базы (ниже), напрямую — никому
revoke insert, update, delete, truncate on public.audit_log from anon, authenticated;
grant select on public.audit_log to authenticated;

-- записать событие (кто — определяется сам)
create or replace function public.audit_write(p_action text, p_site text, p_details jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  p profiles%rowtype;
  v_name text; v_role text; v_dev text; v_label text;
begin
  if v_uid is not null then
    select * into p from profiles where id = v_uid;
    v_name := coalesce(nullif(p.name, ''), split_part(coalesce(p.email, ''), '@', 1), left(v_uid::text, 8));
    v_role := coalesce(p.role, 'unknown');
    v_dev := coalesce(p.device, left(v_uid::text, 8));
  elsif coalesce(current_setting('app.actor', true), '') <> '' then
    v_name := current_setting('app.actor', true); v_role := 'brigadier';
  else
    v_name := 'система'; v_role := 'system';
  end if;
  if p_site is not null then
    select s.num || ' ' || s.name into v_label from sites s where s.id = p_site;
  end if;
  insert into audit_log (actor, actor_name, actor_role, device, action, site_id, site_label, details)
    values (v_uid, v_name, v_role, v_dev, p_action, p_site,
            coalesce(v_label, p_details->>'site_label'), coalesce(p_details, '{}'::jsonb) - 'site_label');
end $$;
revoke all on function public.audit_write(text, text, jsonb) from public, anon, authenticated;

-- что поменялось: {поле: [было, стало]}
create or replace function public.audit_diff(o jsonb, n jsonb, skip text[]) returns jsonb
language sql immutable as $$
  select coalesce(jsonb_object_agg(k, jsonb_build_array(o->k, n->k)), '{}'::jsonb)
  from jsonb_object_keys(n) k
  where not (k = any(skip)) and (o->k) is distinct from (n->k)
$$;

-- триггер журнала для всех таблиц
create or replace function public.audit_row() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  t text := TG_TABLE_NAME;
  o jsonb := case when TG_OP <> 'INSERT' then to_jsonb(OLD) else null end;
  n jsonb := case when TG_OP <> 'DELETE' then to_jsonb(NEW) else null end;
  r jsonb := coalesce(n, o);
  d jsonb;
  a text;
  sid text;
begin
  sid := case when t = 'sites' then r->>'id' when t in ('points','photos','orders') then r->>'site_id' else null end;
  -- удаление вместе с объектом записывается одной строкой «объект удалён»
  if TG_OP = 'DELETE' and t in ('points','photos','orders') and not exists (select 1 from sites where id = sid) then
    return OLD;
  end if;

  if t = 'sites' then
    if TG_OP = 'INSERT' then a := 'site_add'; d := jsonb_build_object('site_label', r->>'num' || ' ' || (r->>'name'));
    elsif TG_OP = 'DELETE' then a := 'site_del'; d := jsonb_build_object('site_label', r->>'num' || ' ' || (r->>'name'));
    else
      d := public.audit_diff(o, n, array['archived_at','created_at']);
      if d = '{}'::jsonb then return NEW; end if;
      a := case when d ? 'archived' then (case when (n->>'archived')::boolean then 'site_archive' else 'site_restore' end)
                when (d - 'status') = '{}'::jsonb then 'site_status' else 'site_edit' end;
    end if;
  elsif t = 'points' then
    if TG_OP = 'INSERT' then a := 'point_add'; d := jsonb_build_object('ord', r->'ord');
    elsif TG_OP = 'DELETE' then a := 'point_del'; d := jsonb_build_object('ord', r->'ord', 'point_no', r->'point_no');
    else
      d := public.audit_diff(o, n, array['updated_at','updated_by']);
      if d = '{}'::jsonb then return NEW; end if;
      a := case when (d - 'status') = '{}'::jsonb then 'point_status' else 'point_edit' end;
      d := d || jsonb_build_object('ord', r->'ord', 'point_no', r->'point_no');
    end if;
  elsif t = 'photos' then
    if TG_OP = 'UPDATE' then return NEW; end if;
    a := case when TG_OP = 'INSERT' then 'photo_add' else 'photo_del' end;
    d := jsonb_build_object('path', r->'path', 'point_idx', r->'point_idx',
           'point_no', (select p.point_no from points p where p.id = (r->>'point_id')::uuid));
  elsif t = 'orders' then
    if TG_OP = 'INSERT' then a := 'order_send'; d := '{}'::jsonb;
    elsif TG_OP = 'DELETE' then a := 'order_cancel'; d := '{}'::jsonb;
    else
      d := public.audit_diff(o, n, array['seen','submitted_at','token']);
      if d = '{}'::jsonb then return NEW; end if;
      a := case when d ? 'state' then 'order_' || (n->>'state') else 'order_draft' end;
      if a = 'order_open' then a := 'order_draft'; end if;
    end if;
  elsif t = 'crew' then
    a := case TG_OP when 'INSERT' then 'crew_add' when 'DELETE' then 'crew_del' else 'crew_edit' end;
    d := case when TG_OP = 'UPDATE' then public.audit_diff(o, n, array['created_at']) else '{}'::jsonb end
         || jsonb_build_object('name', r->'name');
  elsif t = 'profiles' then
    if TG_OP <> 'UPDATE' or not public.is_director() or OLD.role = 'pending' then return coalesce(NEW, OLD); end if;
    d := public.audit_diff(o, n, array['last_seen','created_at']);
    if d = '{}'::jsonb then return NEW; end if;
    a := 'user_edit';
    d := d || jsonb_build_object('user', coalesce(nullif(r->>'name',''), split_part(coalesce(r->>'email',''), '@', 1)));
  elsif t = 'settings' then
    a := 'worker_link_new'; d := '{}'::jsonb;
  end if;

  perform public.audit_write(a, sid, d);
  return coalesce(NEW, OLD);
end $$;

do $$ declare t text; begin
  foreach t in array array['sites','points','photos','orders','crew','profiles','settings'] loop
    execute format('drop trigger if exists audit_%1$s on public.%1$s', t);
    execute format('create trigger audit_%1$s after insert or update or delete on public.%1$s
                    for each row execute function public.audit_row()', t);
  end loop;
end $$;

-- вход директора в программу
create or replace function public.log_login() returns void
language sql security definer set search_path = public as $$
  select public.audit_write('login', null, '{}'::jsonb) where auth.uid() is not null
$$;
grant execute on function public.log_login() to authenticated;

-- бригадир по ссылке: имя в журнал
create or replace function public.order_actor(p_token text, p_data jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare v text;
begin
  select coalesce(nullif(trim(p_data->>'brigadier'), ''), nullif(brigadier, ''), 'бригадир') || ' (по ссылке)'
    into v from orders where token = p_token;
  perform set_config('app.actor', coalesce(v, 'бригадир (по ссылке)'), true);
end $$;
revoke all on function public.order_actor(text, jsonb) from public, anon, authenticated;

-- ---------- Права рабочего: только статус и фото ----------
-- рабочий меняет у объекта только статус
drop policy if exists p_sites_wupd on public.sites;
create policy p_sites_wupd on public.sites for update to authenticated
  using (public.is_member() and public.can_access(id)) with check (public.is_member() and public.can_access(id));

create or replace function public.guard_member() returns trigger
language plpgsql as $$
begin
  if auth.uid() is null or public.is_director() then return NEW; end if;
  if TG_TABLE_NAME = 'sites' then
    if (to_jsonb(NEW) - 'status') is distinct from (to_jsonb(OLD) - 'status') then
      raise exception 'Рабочий может менять только статус'; end if;
  elsif TG_TABLE_NAME = 'points' then
    NEW.updated_by := auth.uid(); NEW.updated_at := now();
    if (to_jsonb(NEW) - array['status','updated_by','updated_at']) is distinct from (to_jsonb(OLD) - array['status','updated_by','updated_at']) then
      raise exception 'Рабочий может менять только статус'; end if;
  end if;
  return NEW;
end $$;
drop trigger if exists guard_sites on public.sites;
create trigger guard_sites before update on public.sites for each row execute function public.guard_member();
drop trigger if exists guard_points on public.points;
create trigger guard_points before update on public.points for each row execute function public.guard_member();

-- добавлять точки, отчёты, визиты — только директор (рабочий — только фото)
drop policy if exists p_pts_ins on public.points;
create policy p_pts_ins on public.points for insert to authenticated with check (public.is_director());
drop policy if exists p_rep_ins on public.reports;
create policy p_rep_ins on public.reports for insert to authenticated with check (public.is_director());
drop policy if exists p_vis_ins on public.visits;
create policy p_vis_ins on public.visits for insert to authenticated with check (public.is_director());

-- рабочий не видит других людей и чужие визиты
drop policy if exists p_profiles_sel on public.profiles;
create policy p_profiles_sel on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_director());
drop policy if exists p_vis_sel on public.visits;
create policy p_vis_sel on public.visits for select to authenticated
  using (public.can_access(site_id) and (public.is_director() or user_id = auth.uid()));

-- фото: директор и рабочие видят все фото работ
drop policy if exists "photos_read" on storage.objects;
create policy "photos_read" on storage.objects for select to authenticated
  using (bucket_id = 'photos'
         and (public.is_director()
              or (public.is_member() and (split_part(name, '/', 1) = 'o' or public.can_access(split_part(name, '/', 1))))));

-- директора не могут случайно остаться без директора
create or replace function public.guard_profiles() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if OLD.role = 'director' and NEW.role <> 'director' then
    if OLD.id = auth.uid() then raise exception 'Нельзя менять роль самому себе'; end if;
    if not exists (select 1 from profiles where role = 'director' and id <> OLD.id) then
      raise exception 'Должен остаться хотя бы один директор'; end if;
  end if;
  return NEW;
end $$;
drop trigger if exists guard_profiles on public.profiles;
create trigger guard_profiles before update on public.profiles for each row execute function public.guard_profiles();

-- ---------- Вход рабочего по ссылке ----------
create or replace function public.worker_join(p_token text, p_name text, p_device text) returns void
language plpgsql security definer set search_path = public as $$
declare v_name text := left(trim(coalesce(p_name, '')), 40); v_dev text := left(coalesce(p_device, ''), 40);
begin
  if auth.uid() is null then raise exception 'Нет входа'; end if;
  if not exists (select 1 from settings where key = 'worker_token' and value = p_token) then
    raise exception 'Ссылка для рабочих недействительна. Попросите у директора новую.'; end if;
  if length(v_name) < 2 then raise exception 'Впишите своё имя'; end if;
  if v_dev <> '' and exists (select 1 from profiles where device = v_dev and role = 'blocked') then
    raise exception 'Доступ закрыт. Обратитесь к директору.'; end if;
  update profiles set role = 'worker', all_sites = true, name = v_name, device = nullif(v_dev, ''), last_seen = now()
   where id = auth.uid() and role = 'pending';
  if not found then raise exception 'Доступ закрыт. Обратитесь к директору.'; end if;
  perform public.audit_write('worker_join', null, '{}'::jsonb);
end $$;
grant execute on function public.worker_join(text, text, text) to authenticated;

-- ---------- Директор добавляет директоров ----------
create or replace function public.admin_create_user(p_login text, p_password text, p_name text) returns uuid
language plpgsql security definer set search_path = public, extensions, auth as $$
declare
  v_login text := lower(trim(coalesce(p_login, '')));
  v_email text;
  v_id uuid := gen_random_uuid();
begin
  if not public.is_director() then raise exception 'Только для директора'; end if;
  if v_login !~ '^[a-z0-9][a-z0-9._-]{1,29}$' then
    raise exception 'Имя пользователя: латинские буквы и цифры, от 2 символов'; end if;
  if length(coalesce(p_password, '')) < 6 then raise exception 'Пароль — от 6 символов'; end if;
  v_email := v_login || '@objects2026.app';
  if exists (select 1 from auth.users where lower(email) = v_email) then raise exception 'Такой пользователь уже есть'; end if;
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
                          raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
                          confirmation_token, recovery_token, email_change_token_new, email_change)
  values ('00000000-0000-0000-0000-000000000000', v_id, 'authenticated', 'authenticated', v_email,
          crypt(p_password, gen_salt('bf')), now(),
          '{"provider":"email","providers":["email"]}'::jsonb, jsonb_build_object('name', coalesce(p_name, '')),
          now(), now(), '', '', '', '');
  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), v_id, v_id::text,
          jsonb_build_object('sub', v_id::text, 'email', v_email, 'email_verified', true),
          'email', now(), now(), now());
  update profiles set role = 'director', name = coalesce(nullif(trim(p_name), ''), v_login) where id = v_id;
  perform public.audit_write('user_add', null, jsonb_build_object('user', v_login));
  return v_id;
end $$;
grant execute on function public.admin_create_user(text, text, text) to authenticated;

create or replace function public.admin_set_password(p_user uuid, p_password text) returns void
language plpgsql security definer set search_path = public, extensions, auth as $$
begin
  if not public.is_director() then raise exception 'Только для директора'; end if;
  if length(coalesce(p_password, '')) < 6 then raise exception 'Пароль — от 6 символов'; end if;
  if not exists (select 1 from profiles where id = p_user and role in ('director','blocked')) then
    raise exception 'Пароль меняется только директорам'; end if;
  update auth.users set encrypted_password = crypt(p_password, gen_salt('bf')), updated_at = now() where id = p_user;
  perform public.audit_write('user_pass', null,
    jsonb_build_object('user', (select coalesce(nullif(name,''), split_part(email,'@',1)) from profiles where id = p_user)));
end $$;
grant execute on function public.admin_set_password(uuid, text) to authenticated;

-- ---------- Бригадир по ссылке: имя в журнале ----------
-- (те же функции, что в обновлении 2, плюс запись имени бригадира в журнал)
create or replace function public.order_add_photo(p_token text, p_path text, p_idx int) returns uuid
language plpgsql security definer set search_path = public as $$
declare o orders%rowtype; v_id uuid;
begin
  select * into o from orders where token = p_token;
  if not found or o.state not in ('open','returned') then raise exception 'Ссылка закрыта'; end if;
  if p_path not like 'o/' || p_token || '/%' or p_path like '%..%' then raise exception 'Неверный файл'; end if;
  if p_idx is null or p_idx < 1 or p_idx > 200 then raise exception 'Неверная точка'; end if;
  if (select count(*) from photos where order_id = o.id) >= 100 then raise exception 'Слишком много фото'; end if;
  perform public.order_actor(p_token, '{}'::jsonb);
  insert into photos (site_id, order_id, point_idx, path, user_id)
    values (o.site_id, o.id, p_idx, p_path, null) returning id into v_id;
  return v_id;
end $$;

create or replace function public.order_del_photo(p_token text, p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.order_open(p_token) then raise exception 'Ссылка закрыта'; end if;
  perform public.order_actor(p_token, '{}'::jsonb);
  delete from photos where id = p_id and order_id = (select id from orders where token = p_token);
end $$;

create or replace function public.order_save_logged(p_token text, p_data jsonb, p_submit boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform public.order_actor(p_token, p_data);
  return public.order_save(p_token, p_data, p_submit);
end $$;
revoke all on function public.order_save_logged(text, jsonb, boolean) from public;
grant execute on function public.order_save_logged(text, jsonb, boolean) to anon, authenticated;

-- бригадир сохраняет наряд только через функцию с записью в журнал
revoke execute on function public.order_save(text, jsonb, boolean) from anon, authenticated;
