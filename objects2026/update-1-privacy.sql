-- =====================================================================
--  Объекты 2026 — обновление 1: рабочие не видят друг друга
--  Supabase → SQL Editor → вставить ВЕСЬ файл → Run. Один раз.
--  (Повторный запуск безопасен.)
--
--  После него рабочий видит:
--    • только свой профиль (не видит имён, email и телефонов других людей);
--    • только свои визиты, свои отчёты и свои фото;
--    • точки объекта (номера, кабели, статус) — без того, кто их менял.
--  Директор по-прежнему видит всё.
-- =====================================================================

-- профили: свой — каждому, все — только директору
drop policy if exists p_profiles_sel on public.profiles;
create policy p_profiles_sel on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_director());

-- визиты: рабочий видит только свои
drop policy if exists p_vis_sel on public.visits;
create policy p_vis_sel on public.visits for select to authenticated
  using (public.can_access(site_id) and (public.is_director() or user_id = auth.uid()));

-- отчёты: рабочий видит только свои
drop policy if exists p_rep_sel on public.reports;
create policy p_rep_sel on public.reports for select to authenticated
  using (public.can_access(site_id) and (public.is_director() or user_id = auth.uid()));

-- фото (записи): рабочий видит только свои
drop policy if exists p_ph_sel on public.photos;
create policy p_ph_sel on public.photos for select to authenticated
  using (public.can_access(site_id) and (public.is_director() or user_id = auth.uid()));

-- фото (файлы): рабочий открывает только свои файлы
drop policy if exists "photos_read" on storage.objects;
create policy "photos_read" on storage.objects for select to authenticated
  using (bucket_id = 'photos'
         and public.can_access(split_part(name, '/', 1))
         and (public.is_director()
              or exists (select 1 from public.photos p
                         where p.path = storage.objects.name and p.user_id = auth.uid())));
