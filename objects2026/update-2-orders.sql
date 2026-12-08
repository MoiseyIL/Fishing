-- =====================================================================
--  Объекты 2026 — обновление 2: наряды по ссылке для бригадира
--  Supabase → SQL Editor → вставить ВЕСЬ файл → Run. Один раз.
--  (Повторный запуск безопасен.)
--
--  Директор отправляет бригадиру ссылку на один объект. Бригадир без
--  регистрации выбирает имена из списка бригады, вписывает сколько
--  точек сделано, сколько кабеля (м), имена точек, фото и примечания,
--  и отправляет. После отправки ссылка закрывается — исправить нельзя,
--  пока директор не вернёт работу на доработку.
-- =====================================================================

-- ---------- Список бригады (ведёт директор) ----------
create table if not exists public.crew (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  phone text,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

-- ---------- Наряды ----------
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  site_id text not null references public.sites(id) on delete cascade,
  token text not null unique
    default replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', ''),
  state text not null default 'open' check (state in ('open','submitted','accepted','returned')),
  brigadier text default '',
  helper text default '',
  done_count int not null default 0,
  cable_m numeric not null default 0,
  notes text default '',
  point_names text[] not null default '{}',
  dir_note text default '',
  seen boolean not null default true,
  created_at timestamptz not null default now(),
  submitted_at timestamptz
);
create index if not exists orders_site on public.orders(site_id);

alter table public.photos add column if not exists order_id uuid references public.orders(id) on delete set null;
alter table public.photos add column if not exists point_idx int;

alter table public.crew   enable row level security;
alter table public.orders enable row level security;

drop policy if exists p_crew_dir on public.crew;
create policy p_crew_dir on public.crew for all to authenticated
  using (public.is_director()) with check (public.is_director());
drop policy if exists p_orders_dir on public.orders;
create policy p_orders_dir on public.orders for all to authenticated
  using (public.is_director()) with check (public.is_director());

grant select, insert, update, delete on public.crew, public.orders to authenticated;

-- ---------- Функции для бригадира (без входа, только по ссылке) ----------
-- открыт ли наряд для заполнения
create or replace function public.order_open(p_token text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from orders where token = p_token and state in ('open','returned'))
$$;

-- можно ли загрузить ещё фото (не больше 100 на наряд)
create or replace function public.order_can_upload(p_token text) returns boolean
language sql stable security definer set search_path = public, storage as $$
  select public.order_open(p_token)
     and (select count(*) from storage.objects
          where bucket_id = 'photos' and name like 'o/' || p_token || '/%') < 100
$$;

-- данные наряда для формы бригадира
create or replace function public.order_get(p_token text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'state', o.state, 'brigadier', o.brigadier, 'helper', o.helper,
    'done_count', o.done_count, 'cable_m', o.cable_m, 'notes', o.notes,
    'point_names', to_jsonb(o.point_names), 'dir_note', o.dir_note,
    'site', jsonb_build_object('num', s.num, 'name', s.name, 'address', s.address,
                               'district', s.district, 'planned', s.planned, 'notes', s.notes),
    'crew', coalesce((select jsonb_agg(c.name order by c.name) from crew c where c.active), '[]'::jsonb),
    'dir_phone', (select p.phone from profiles p where p.role = 'director' and coalesce(p.phone,'') <> ''
                  order by p.created_at limit 1),
    'photos', coalesce((select jsonb_agg(jsonb_build_object('id', ph.id, 'idx', ph.point_idx) order by ph.created_at)
                        from photos ph where ph.order_id = o.id), '[]'::jsonb))
  from orders o join sites s on s.id = o.site_id
  where o.token = p_token and not s.archived
$$;

-- сохранить (p_submit=false) или отправить директору (p_submit=true)
create or replace function public.order_save(p_token text, p_data jsonb, p_submit boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  o orders%rowtype;
  v_brig text := left(trim(coalesce(p_data->>'brigadier', '')), 80);
  v_help text := left(trim(coalesce(p_data->>'helper', '')), 80);
  v_done int;
  v_cable numeric;
  v_names text[];
  has_crew boolean;
  i int;
begin
  select * into o from orders where token = p_token for update;
  if not found then raise exception 'Ссылка недействительна'; end if;
  if o.state not in ('open','returned') then raise exception 'Работа уже отправлена'; end if;

  begin v_done := coalesce((p_data->>'done_count')::int, 0); exception when others then v_done := 0; end;
  begin v_cable := coalesce((p_data->>'cable_m')::numeric, 0); exception when others then v_cable := 0; end;
  if v_done < 0 or v_done > 200 then raise exception 'Неверное количество точек'; end if;
  if v_cable < 0 or v_cable > 100000 then raise exception 'Неверная длина кабеля'; end if;
  select coalesce(array_agg(left(trim(x), 100) order by n), '{}') into v_names
    from jsonb_array_elements_text(coalesce(p_data->'point_names', '[]'::jsonb)) with ordinality t(x, n)
    where n <= 200;

  -- имена — только из списка бригады (если директор его завёл)
  has_crew := exists (select 1 from crew where active);
  if has_crew and v_brig <> '' and not exists (select 1 from crew where active and name = v_brig) then
    raise exception 'Бригадира нет в списке'; end if;
  if has_crew and v_help <> '' and not exists (select 1 from crew where active and name = v_help) then
    raise exception 'Помощника нет в списке'; end if;

  if p_submit then
    if v_brig = '' then raise exception 'Выберите бригадира'; end if;
    if v_done < 1 then raise exception 'Укажите, сколько точек сделано'; end if;
    for i in 1..v_done loop
      if coalesce(v_names[i], '') = '' then raise exception 'Нет имени у точки %', i; end if;
      if not exists (select 1 from photos where order_id = o.id and point_idx = i) then
        raise exception 'Нет фото у точки %', i; end if;
    end loop;
  end if;

  update orders set brigadier = v_brig, helper = v_help, done_count = v_done, cable_m = v_cable,
         notes = left(coalesce(p_data->>'notes', ''), 3000), point_names = v_names,
         state = case when p_submit then 'submitted' else state end,
         submitted_at = case when p_submit then now() else submitted_at end,
         seen = case when p_submit then false else seen end
   where id = o.id;

  if p_submit then
    -- перенести в точки объекта: имя точки, «сделано», фото к точке
    for i in 1..v_done loop
      if not exists (select 1 from points where site_id = o.site_id and ord = i) then
        insert into points (site_id, ord) values (o.site_id, i);
      end if;
      update points set point_no = v_names[i], status = 'done', updated_at = now(), updated_by = null
       where site_id = o.site_id and ord = i;
    end loop;
    update photos ph set point_id = (select id from points p where p.site_id = o.site_id and p.ord = ph.point_idx limit 1)
     where ph.order_id = o.id and ph.point_idx is not null;
    update sites set status = 'progress' where id = o.site_id and status = 'pending';
  end if;
  return public.order_get(p_token);
end $$;

-- записать загруженное фото к точке наряда
create or replace function public.order_add_photo(p_token text, p_path text, p_idx int) returns uuid
language plpgsql security definer set search_path = public as $$
declare o orders%rowtype; v_id uuid;
begin
  select * into o from orders where token = p_token;
  if not found or o.state not in ('open','returned') then raise exception 'Ссылка закрыта'; end if;
  if p_path not like 'o/' || p_token || '/%' or p_path like '%..%' then raise exception 'Неверный файл'; end if;
  if p_idx is null or p_idx < 1 or p_idx > 200 then raise exception 'Неверная точка'; end if;
  if (select count(*) from photos where order_id = o.id) >= 100 then raise exception 'Слишком много фото'; end if;
  insert into photos (site_id, order_id, point_idx, path, user_id)
    values (o.site_id, o.id, p_idx, p_path, null) returning id into v_id;
  return v_id;
end $$;

-- убрать ошибочное фото (пока работа не отправлена)
create or replace function public.order_del_photo(p_token text, p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.order_open(p_token) then raise exception 'Ссылка закрыта'; end if;
  delete from photos where id = p_id and order_id = (select id from orders where token = p_token);
end $$;

revoke all on function public.order_get(text), public.order_save(text, jsonb, boolean),
  public.order_add_photo(text, text, int), public.order_del_photo(text, uuid),
  public.order_open(text), public.order_can_upload(text) from public;
grant execute on function public.order_get(text), public.order_save(text, jsonb, boolean),
  public.order_add_photo(text, text, int), public.order_del_photo(text, uuid),
  public.order_open(text), public.order_can_upload(text) to anon, authenticated;

-- ---------- Хранилище фото ----------
-- бригадир по ссылке может только ЗАГРУЖАТЬ в папку своего наряда (смотреть чужое — нет)
drop policy if exists "photos_order_upload" on storage.objects;
create policy "photos_order_upload" on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'photos' and split_part(name, '/', 1) = 'o'
              and public.order_can_upload(split_part(name, '/', 2)));

-- директор видит все фото; рабочий с аккаунтом (старая схема) — только свои
drop policy if exists "photos_read" on storage.objects;
create policy "photos_read" on storage.objects for select to authenticated
  using (bucket_id = 'photos'
         and (public.is_director()
              or (public.can_access(split_part(name, '/', 1))
                  and exists (select 1 from public.photos p
                              where p.path = storage.objects.name and p.user_id = auth.uid()))));

-- только фото, не больше 10 МБ
update storage.buckets set file_size_limit = 10485760,
  allowed_mime_types = array['image/jpeg','image/png','image/webp','image/heic','image/heif']
  where id = 'photos';
