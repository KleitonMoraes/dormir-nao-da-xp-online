-- Caneca & Dado — migração de segurança (correções da bateria dos 10 agentes, 25/12/2026)
-- NÃO foi executada ainda. Rodar no Supabase: SQL Editor > New query > colar > Run,
-- somente após vistoria do Creitin e aprovação do Kleiton. Fazer backup antes.
-- Pré-requisitos: esquema base + migrações de áudios/histórico/transmissão.

-- 1) Token de espectador separado do código de convite de jogador.
alter table public.rooms add column if not exists spectator_token text;
create unique index if not exists rooms_spectator_token_idx
  on public.rooms (spectator_token) where spectator_token is not null;

create or replace function public.spectator_feed_token(p_token text)
returns jsonb language plpgsql security definer set search_path = public stable as $$
declare v_room public.rooms%rowtype; v_result jsonb;
begin
  if p_token is null or length(trim(p_token)) < 20 then return null; end if;
  select * into v_room from public.rooms
   where spectator_token = trim(p_token) and spectator_enabled limit 1;
  if not found then return null; end if;
  select jsonb_build_object(
    'room', jsonb_build_object('name', v_room.name, 'mode', v_room.mode, 'rule_system', v_room.rule_system),
    'members', coalesce((select jsonb_agg(jsonb_build_object('username', p.username, 'role', m.role) order by m.joined_at)
      from public.room_members m join public.profiles p on p.id = m.user_id where m.room_id = v_room.id), '[]'::jsonb),
    'messages', coalesce((select jsonb_agg(x order by x.created_at) from (
      select msg.body, msg.created_at, p.username from public.messages msg
      join public.profiles p on p.id = msg.user_id
      where msg.room_id = v_room.id and msg.body not like '📜 REGRAS DA MESA%'
      order by msg.created_at desc limit 100) x), '[]'::jsonb),
    'dice_rolls', coalesce((select jsonb_agg(x order by x.created_at) from (
      select d.notation, d.result, d.created_at, p.username from public.dice_rolls d
      join public.profiles p on p.id = d.user_id where d.room_id = v_room.id
      order by d.created_at desc limit 100) x), '[]'::jsonb),
    'voice_messages', coalesce((select jsonb_agg(x order by x.created_at) from (
      select v.storage_path, v.duration_seconds, v.created_at, p.username from public.voice_messages v
      join public.profiles p on p.id = v.user_id where v.room_id = v_room.id
      order by v.created_at desc limit 100) x), '[]'::jsonb)
  ) into v_result;
  return v_result;
end $$;
revoke all on function public.spectator_feed_token(text) from public;
grant execute on function public.spectator_feed_token(text) to anon, authenticated;
-- Fecha o caminho antigo (código de convite como espectador), só se a
-- função antiga existir com essa assinatura (senão o script pararia):
do $$
begin
  if exists (select 1 from pg_proc pr join pg_namespace n on n.oid = pr.pronamespace
              where n.nspname = 'public' and pr.proname = 'spectator_feed'
                and pg_get_function_identity_arguments(pr.oid) = 'text') then
    execute 'revoke execute on function public.spectator_feed(text) from anon, authenticated';
  end if;
end $$;

-- 2) Gestão da sala pelo dono/mestre: expulsar, transferir, excluir.
drop policy if exists "dono expulsa membro" on public.room_members;
create policy "dono expulsa membro" on public.room_members for delete
  using (exists (select 1 from public.rooms r where r.id = room_id and r.owner_id = auth.uid()));
drop policy if exists "dono altera papel membro" on public.room_members;
create policy "dono altera papel membro" on public.room_members for update
  using (exists (select 1 from public.rooms r where r.id = room_id and r.owner_id = auth.uid()))
  with check (exists (select 1 from public.rooms r where r.id = room_id and r.owner_id = auth.uid()));
drop policy if exists "dono exclui sala" on public.rooms;
create policy "dono exclui sala" on public.rooms for delete using (owner_id = auth.uid());
-- NOTA FKs/CASCADE: antes de rodar, confira com a consulta abaixo se as FKs
-- de messages/dice_rolls/voice_messages/room_files/room_members apontando
-- para rooms/profiles têm ON DELETE CASCADE (confdeltype = 'c'). Sem isso,
-- excluir sala/conta falha sem apagar nada (seguro, mas não conclui) e as
-- FKs precisam ser ajustadas antes.
--   select conname, conrelid::regclass, confrelid::regclass, confdeltype
--     from pg_constraint where contype = 'f'
--      and confrelid in ('public.rooms'::regclass, 'public.profiles'::regclass);

-- 3) Regras da mesa: marcador só do dono (trava no servidor, além do cliente).
--    Se já existir policy de insert em messages, esta é restritiva adicional:
drop policy if exists "marcador regras so dono" on public.messages;
create policy "marcador regras so dono" on public.messages as restrictive for insert
  with check (
    body not like '📜 REGRAS DA MESA%'
    or exists (select 1 from public.rooms r where r.id = room_id and r.owner_id = auth.uid())
  );

-- 4) Denúncias/moderação.
create table if not exists public.reports (
  id uuid primary key default gen_random_uuid(),
  reporter_id uuid not null references public.profiles(id) on delete cascade,
  room_id uuid references public.rooms(id) on delete set null,
  reason text not null check (char_length(reason) between 3 and 1000),
  status text not null default 'aberta',
  created_at timestamptz not null default now()
);
alter table public.reports enable row level security;
drop policy if exists "usuario denuncia" on public.reports;
create policy "usuario denuncia" on public.reports for insert
  with check (reporter_id = auth.uid());
drop policy if exists "usuario ve proprias denuncias" on public.reports;
create policy "usuario ve proprias denuncias" on public.reports for select
  using (reporter_id = auth.uid());
-- Moderação: dono do app lê/atualiza pelo painel do Supabase (service role).

-- 5) Exclusão da própria conta e dados.
create or replace function public.delete_my_account()
returns void language plpgsql security definer set search_path = public as $$
declare v_uid uuid := auth.uid();
begin
  if v_uid is null then raise exception 'sem sessao'; end if;
  delete from public.reports where reporter_id = v_uid;
  delete from public.vip_redeem_attempts where user_id = v_uid;
  delete from public.vip_grants where user_id = v_uid;
  delete from public.app_roles where user_id = v_uid;
  delete from public.messages where user_id = v_uid;
  delete from public.dice_rolls where user_id = v_uid;
  delete from public.voice_messages where user_id = v_uid;
  delete from public.room_members where user_id = v_uid;
  delete from public.characters where owner_id = v_uid;
  delete from public.rule_sets where owner_id = v_uid;
  -- Salas do usuário: apaga (ajustar se preferir transferir antes).
  delete from public.rooms where owner_id = v_uid;
  delete from public.profiles where id = v_uid;
  delete from auth.users where id = v_uid;
end $$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;
-- NOTA: objetos no Storage (áudios/arquivos/imagens do usuário) não são
-- apagados por esta função; limpar por rotina/painel antes de publicar.
-- ATENÇÃO: apagar a conta também apaga as salas dela (com o conteúdo dos
-- outros membros dentro, se houver CASCADE) — avisar/transferir antes.

-- 6) Voz/vídeo: canal privado voice-<room_id> só para membros.
--    Requer Realtime Authorization ligado no projeto. Policies em
--    realtime.messages (conferir nomes/colunas na versão do projeto):
-- drop policy if exists "voz so membros leem" on realtime.messages;
-- create policy "voz so membros leem" on realtime.messages for select to authenticated
--   using (extension = 'broadcast' and topic like 'voice-%'
--     and public.is_room_member((substring(topic from 7))::uuid));
-- drop policy if exists "voz so membros enviam" on realtime.messages;
-- create policy "voz so membros enviam" on realtime.messages for insert to authenticated
--   with check (extension = 'broadcast' and topic like 'voice-%'
--     and public.is_room_member((substring(topic from 7))::uuid));
-- Sem rodar isto, a trava de voz é só do cliente (não confiar nela sozinha).

-- =====================================================================
-- 7) VIP + administrador + senha da mesa (25/12/2026)
--    Básico grátis; VIP R$ 9,90/mês ou R$ 29,90 vitalício (compra só
--    na Play Store depois). Kleiton = admin com VIP vitalício grátis.
--    Senha da mesa NUNCA em texto puro: só hash com sal (SHA-256 via
--    pgcrypto) no servidor; resgate e troca só por RPC.
-- =====================================================================
create extension if not exists pgcrypto with schema extensions;

-- Papéis do app (quem é administrador). Sem policy: ninguém lê/escreve
-- direto pela API; só as funções security definer abaixo mexem aqui.
create table if not exists public.app_roles (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.app_roles enable row level security;

-- Concessões de VIP. expires_at null = vitalício.
create table if not exists public.vip_grants (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  source text not null check (source in ('admin','codigo','compra')),
  expires_at timestamptz,
  granted_by uuid references public.profiles(id) on delete set null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists vip_grants_user_idx on public.vip_grants (user_id)
  where revoked_at is null;
alter table public.vip_grants enable row level security;
-- Usuário vê só as próprias concessões (status); escrita só via RPC.
drop policy if exists "ve proprios vip grants" on public.vip_grants;
create policy "ve proprios vip grants" on public.vip_grants for select
  using (user_id = auth.uid());

-- Senha da mesa: uma ativa por vez (trocar desativa a antiga).
create table if not exists public.vip_codes (
  id uuid primary key default gen_random_uuid(),
  label text not null default 'mesa',
  code_salt text not null,
  code_hash text not null,
  max_uses integer not null default 0 check (max_uses >= 0), -- 0 = sem limite
  uses_count integer not null default 0 check (uses_count >= 0),
  active boolean not null default true,
  updated_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists vip_codes_one_active_idx
  on public.vip_codes (label) where active;
alter table public.vip_codes enable row level security;
-- Sem policies de propósito: hash nunca é legível pela API.

-- Registro de tentativas de resgate (rate-limit e auditoria).
create table if not exists public.vip_redeem_attempts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  success boolean not null,
  created_at timestamptz not null default now()
);
create index if not exists vip_redeem_attempts_user_idx
  on public.vip_redeem_attempts (user_id, created_at desc);
alter table public.vip_redeem_attempts enable row level security;

create or replace function public.is_admin()
returns boolean language sql security definer set search_path = public stable as $$
  select coalesce((select is_admin from public.app_roles where user_id = auth.uid()), false);
$$;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

create or replace function public.my_vip_status()
returns jsonb language plpgsql security definer set search_path = public stable as $$
declare v_uid uuid := auth.uid(); v_grant public.vip_grants%rowtype; v_found boolean; v_admin boolean;
begin
  if v_uid is null then raise exception 'sem sessao'; end if;
  select * into v_grant from public.vip_grants
   where user_id = v_uid and revoked_at is null
     and (expires_at is null or expires_at > now())
   order by (expires_at is null) desc, expires_at desc limit 1;
  v_found := found; v_admin := public.is_admin();
  return jsonb_build_object(
    'is_admin', v_admin,
    'is_vip', v_found or v_admin,
    'source', case when v_found then v_grant.source
                   when v_admin then 'admin' end,
    'expires_at', case when v_found then v_grant.expires_at end);
end $$;
revoke all on function public.my_vip_status() from public, anon;
grant execute on function public.my_vip_status() to authenticated;

-- Resgate da senha da mesa: confere hash, limite e rate-limit (10/hora).
-- Quem resgata ganha VIP vitalício (origem 'codigo'), uma vez só por conta:
-- se já é VIP, não consome uso novo.
create or replace function public.redeem_vip_code(p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := auth.uid(); v_code public.vip_codes%rowtype;
        v_tentativas integer; v_ja boolean;
begin
  if v_uid is null then raise exception 'sem sessao'; end if;
  if p_code is null or length(trim(p_code)) < 4 then
    raise exception 'senha da mesa invalida';
  end if;
  select count(*) into v_tentativas from public.vip_redeem_attempts
   where user_id = v_uid and created_at > now() - interval '1 hour';
  if v_tentativas >= 10 then raise exception 'muitas tentativas'; end if;

  select exists(select 1 from public.vip_grants
    where user_id = v_uid and revoked_at is null
      and (expires_at is null or expires_at > now())) into v_ja;
  if v_ja or public.is_admin() then
    insert into public.vip_redeem_attempts(user_id, success) values (v_uid, true);
    return public.my_vip_status();
  end if;

  select * into v_code from public.vip_codes
   where label = 'mesa' and active
     and code_hash = encode(extensions.digest(code_salt || trim(p_code), 'sha256'), 'hex')
   for update;
  if not found then
    insert into public.vip_redeem_attempts(user_id, success) values (v_uid, false);
    raise exception 'senha da mesa incorreta';
  end if;
  if v_code.max_uses > 0 and v_code.uses_count >= v_code.max_uses then
    insert into public.vip_redeem_attempts(user_id, success) values (v_uid, false);
    raise exception 'limite de usos atingido';
  end if;
  update public.vip_codes set uses_count = uses_count + 1, updated_at = now()
   where id = v_code.id;
  insert into public.vip_grants(user_id, source, expires_at, granted_by)
    values (v_uid, 'codigo', null, v_code.updated_by);
  insert into public.vip_redeem_attempts(user_id, success) values (v_uid, true);
  return public.my_vip_status();
end $$;
revoke all on function public.redeem_vip_code(text) from public, anon;
grant execute on function public.redeem_vip_code(text) to authenticated;

-- Admin troca a senha da mesa: antiga morre, contagem recomeça.
create or replace function public.admin_set_vip_code(p_code text, p_max_uses integer default 0)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_salt text;
begin
  if not public.is_admin() then raise exception 'apenas admin'; end if;
  if p_code is null or length(trim(p_code)) < 6 then
    raise exception 'senha da mesa invalida: minimo 6 caracteres';
  end if;
  v_salt := encode(extensions.gen_random_bytes(16), 'hex');
  update public.vip_codes set active = false, updated_at = now()
   where label = 'mesa' and active;
  insert into public.vip_codes(label, code_salt, code_hash, max_uses, uses_count, active, updated_by)
    values ('mesa', v_salt,
            encode(extensions.digest(v_salt || trim(p_code), 'sha256'), 'hex'),
            greatest(coalesce(p_max_uses, 0), 0), 0, true, auth.uid());
  return jsonb_build_object('ok', true, 'max_uses', greatest(coalesce(p_max_uses, 0), 0));
end $$;
revoke all on function public.admin_set_vip_code(text, integer) from public, anon;
grant execute on function public.admin_set_vip_code(text, integer) to authenticated;

-- Admin libera VIP vitalício por e-mail (conta precisa existir no app).
create or replace function public.admin_grant_vip(p_email text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_target uuid;
begin
  if not public.is_admin() then raise exception 'apenas admin'; end if;
  select id into v_target from auth.users
   where lower(email) = lower(trim(coalesce(p_email, ''))) limit 1;
  if v_target is null then raise exception 'conta nao encontrada para esse e-mail'; end if;
  if not exists (select 1 from public.profiles where id = v_target) then
    raise exception 'conta sem perfil no app ainda';
  end if;
  if not exists (select 1 from public.vip_grants
      where user_id = v_target and revoked_at is null and expires_at is null) then
    insert into public.vip_grants(user_id, source, expires_at, granted_by)
      values (v_target, 'admin', null, auth.uid());
  end if;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.admin_grant_vip(text) from public, anon;
grant execute on function public.admin_grant_vip(text) to authenticated;

create or replace function public.admin_revoke_vip(p_email text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_target uuid;
begin
  if not public.is_admin() then raise exception 'apenas admin'; end if;
  select id into v_target from auth.users
   where lower(email) = lower(trim(coalesce(p_email, ''))) limit 1;
  if v_target is null then raise exception 'conta nao encontrada para esse e-mail'; end if;
  update public.vip_grants set revoked_at = now()
   where user_id = v_target and revoked_at is null;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.admin_revoke_vip(text) from public, anon;
grant execute on function public.admin_revoke_vip(text) to authenticated;

-- Painel admin: usos da senha + lista de VIPs ativos (só admin).
create or replace function public.admin_vip_overview()
returns jsonb language plpgsql security definer set search_path = public stable as $$
declare v_code public.vip_codes%rowtype;
begin
  if not public.is_admin() then raise exception 'apenas admin'; end if;
  select * into v_code from public.vip_codes where label = 'mesa' and active limit 1;
  return jsonb_build_object(
    'code_active', found,
    'code_uses', case when found then v_code.uses_count else 0 end,
    'code_max_uses', case when found then v_code.max_uses else 0 end,
    'vip_total', (select count(distinct user_id) from public.vip_grants
                   where revoked_at is null and (expires_at is null or expires_at > now())),
    'grants', coalesce((select jsonb_agg(jsonb_build_object(
        'email', u.email, 'username', p.username, 'source', g.source,
        'expires_at', g.expires_at) order by g.created_at)
      from public.vip_grants g
      join auth.users u on u.id = g.user_id
      left join public.profiles p on p.id = g.user_id
      where g.revoked_at is null and (g.expires_at is null or g.expires_at > now())), '[]'::jsonb));
end $$;
revoke all on function public.admin_vip_overview() from public, anon;
grant execute on function public.admin_vip_overview() to authenticated;

-- Seed do administrador: Kleiton (pelo e-mail, sem UUID inventado).
-- Se a conta ainda não existir em auth.users, nada é inserido: crie a
-- conta no app com esse e-mail, rode de novo SÓ este bloco e confira.
do $$
declare v_kleiton uuid;
begin
  select id into v_kleiton from auth.users
   where lower(email) = 'kleiton.almeidamoraes@gmail.com' limit 1;
  if v_kleiton is null then
    raise notice 'Conta do Kleiton nao encontrada em auth.users: seed admin/VIP pulado. Crie a conta e rode este bloco de novo.';
    return;
  end if;
  if not exists (select 1 from public.profiles where id = v_kleiton) then
    raise notice 'Conta do Kleiton existe mas sem perfil no app: entre uma vez no app e rode este bloco de novo.';
    return;
  end if;
  insert into public.app_roles(user_id, is_admin) values (v_kleiton, true)
    on conflict (user_id) do update set is_admin = true;
  if not exists (select 1 from public.vip_grants
      where user_id = v_kleiton and revoked_at is null and expires_at is null) then
    insert into public.vip_grants(user_id, source, expires_at, granted_by)
      values (v_kleiton, 'admin', null, v_kleiton);
  end if;
end $$;
