-- =====================================================================
-- Объекты 2026 — обновление 4: главный директор и обычные директора
-- Запускать ПОСЛЕ update-3-roles-log.sql. Можно запускать повторно.
--
-- Главный директор: всё, включая журнал, директоров, ссылку для рабочих,
--                   изменение списка бригады.
-- Обычный директор: объекты, Excel, точки, наряды, выгрузка, архив,
--                   удаление объектов; список бригады только смотрит;
--                   не видит, кто что сделал (имена людей и журнал).
-- =====================================================================

alter table public.profiles add column if not exists main boolean not null default false;

-- главным становится самый первый директор (если главного ещё нет)
update public.profiles set main = true
 where id = (select id from public.profiles where role = 'director' order by created_at limit 1)
   and not exists (select 1 from public.profiles where main and role = 'director');

create or replace function public.is_main() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role = 'director' and main from profiles where id = auth.uid()), false)
$$;
grant execute on function public.is_main() to authenticated;

-- самый первый директор в новой базе тоже главный
create or replace function public.first_main() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if NEW.role = 'director' and not exists (select 1 from profiles where main and role = 'director') then
    NEW.main := true;
  end if;
  return NEW;
end $$;
drop trigger if exists first_main on public.profiles;
create trigger first_main before insert on public.profiles for each row execute function public.first_main();

-- ---------- Журнал, ссылка рабочих — только главный ----------
drop policy if exists p_audit_sel on public.audit_log;
create policy p_audit_sel on public.audit_log for select to authenticated using (public.is_main());

drop policy if exists p_settings_dir on public.settings;
create policy p_settings_dir on public.settings for all to authenticated
  using (public.is_main()) with check (public.is_main());

-- ---------- Бригада: директора видят, меняет главный ----------
drop policy if exists p_crew_dir on public.crew;
drop policy if exists p_crew_sel on public.crew;
drop policy if exists p_crew_main on public.crew;
create policy p_crew_sel on public.crew for select to authenticated using (public.is_director());
create policy p_crew_main on public.crew for all to authenticated
  using (public.is_main()) with check (public.is_main());

-- ---------- Люди: видит и меняет только главный ----------
drop policy if exists p_profiles_sel on public.profiles;
create policy p_profiles_sel on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_main());

drop policy if exists p_profiles_upd on public.profiles;
create policy p_profiles_upd on public.profiles for update to authenticated
  using (public.is_main() or (id = auth.uid() and public.is_director()))
  with check (public.is_main() or (id = auth.uid() and public.is_director()));

drop policy if exists p_profiles_del on public.profiles;
create policy p_profiles_del on public.profiles for delete to authenticated
  using (public.is_main() and id <> auth.uid());

-- посещения (кто открывал объект) — только главный
drop policy if exists p_vis_sel on public.visits;
create policy p_vis_sel on public.visits for select to authenticated
  using (public.can_access(site_id) and (public.is_main() or user_id = auth.uid()));

-- ---------- Защита ролей ----------
-- security invoker: так видно, кто меняет — человек напрямую ('authenticated')
-- или проверенная функция программы (вход рабочего, создание директора)
create or replace function public.guard_profiles() returns trigger
language plpgsql security invoker set search_path = public as $$
begin
  if current_user not in ('authenticated', 'anon') then return NEW; end if;
  if not public.is_main() then
    -- не главный может поменять у себя только имя и телефон
    NEW.role := OLD.role; NEW.main := OLD.main; NEW.all_sites := OLD.all_sites;
    NEW.device := OLD.device; NEW.email := OLD.email;
    return NEW;
  end if;
  if OLD.id = auth.uid() and (NEW.role <> OLD.role or NEW.main <> OLD.main) then
    raise exception 'Нельзя менять роль самому себе'; end if;
  if NEW.role <> 'director' then NEW.main := false; end if;
  if OLD.role = 'director' and OLD.main and not (NEW.role = 'director' and NEW.main)
     and not exists (select 1 from profiles where role = 'director' and main and id <> OLD.id) then
    raise exception 'Должен остаться хотя бы один главный директор'; end if;
  return NEW;
end $$;
drop trigger if exists guard_profiles on public.profiles;
create trigger guard_profiles before update on public.profiles for each row execute function public.guard_profiles();

-- ---------- Директоров создаёт и меняет только главный ----------
do $$ begin
  -- в admin_create_user / admin_set_password проверка is_director() -> is_main()
  execute replace(pg_get_functiondef('public.admin_create_user(text,text,text)'::regprocedure),
                  'if not public.is_director() then raise exception ''Только для директора''',
                  'if not public.is_main() then raise exception ''Только для главного директора''');
  execute replace(pg_get_functiondef('public.admin_set_password(uuid,text)'::regprocedure),
                  'if not public.is_director() then raise exception ''Только для директора''',
                  'if not public.is_main() then raise exception ''Только для главного директора''');
end $$;

-- проверка: должно быть 'true' в обеих строках
select 'create_user защищена' as check, position('is_main()' in pg_get_functiondef('public.admin_create_user(text,text,text)'::regprocedure)) > 0 as ok
union all
select 'set_password защищена', position('is_main()' in pg_get_functiondef('public.admin_set_password(uuid,text)'::regprocedure)) > 0
union all
select 'главный директор есть', exists (select 1 from public.profiles where role = 'director' and main);
