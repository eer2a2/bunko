-- Bunko eşitleme kurulumu. Supabase > SQL Editor'a yapıştır, Run de.
-- En altta çıkan "esitleme_kodu" sana özeldir; kimseyle paylaşma.
-- Kodu kaybedersen bu dosyayı yeniden çalıştır: kayıtlar kalır, yeni kod gelir.
-- ARES tablolarına dokunmaz.

create table if not exists public.bunko_alan (
  id smallint primary key default 1 check (id = 1),
  ozet bytea not null
);
create table if not exists public.bunko_kayit (
  k   text primary key check (length(k) <= 200),
  v   jsonb,
  mt  bigint  not null,
  sil boolean not null default false,
  seq bigint  not null
);
create index if not exists bunko_kayit_seq on public.bunko_kayit (seq);
create sequence if not exists public.bunko_seq;

-- Tablolara dışarıdan doğrudan erişim yok; tek yol aşağıdaki iki işlev.
alter table public.bunko_alan  enable row level security;
alter table public.bunko_kayit enable row level security;
revoke all on public.bunko_alan, public.bunko_kayit from public, anon, authenticated;
revoke all on sequence public.bunko_seq from public, anon, authenticated;

create or replace function public.bunko_izin(kod text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if kod is null or not exists (
    select 1 from public.bunko_alan a
    where a.ozet = pg_catalog.sha256(pg_catalog.convert_to(kod, 'UTF8'))
  ) then
    raise exception 'KOD_YANLIS' using errcode = '28000';
  end if;
end $$;

-- "sonra"dan yeni kayıtları sırayla verir (tur: d = kayıt, b = kapak)
create or replace function public.bunko_al(kod text, sonra bigint, tur text, adet int) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform public.bunko_izin(kod);
  select coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
           'k', x.k, 'v', x.v, 'mt', x.mt, 'sil', x.sil, 'seq', x.seq) order by x.seq), '[]'::jsonb)
    into r
  from (select * from public.bunko_kayit t
        where t.seq > sonra and pg_catalog.left(t.k, 2) = tur || ':'
        order by t.seq limit least(greatest(adet, 1), 300)) x;
  return r;
end $$;

-- Kayıtları yazar; aynı kayıtta daha yeni olan kazanır
create or replace function public.bunko_ver(kod text, kayitlar jsonb) returns integer
language plpgsql security definer set search_path = '' as $$
declare e jsonb; n integer := 0;
begin
  perform public.bunko_izin(kod);
  perform pg_catalog.pg_advisory_xact_lock(784512);
  for e in select * from pg_catalog.jsonb_array_elements(kayitlar) loop
    insert into public.bunko_kayit as t (k, v, mt, sil, seq)
    values (e->>'k', case when (e->>'sil')::boolean then null else e->'v' end,
            (e->>'mt')::bigint, coalesce((e->>'sil')::boolean, false),
            pg_catalog.nextval('public.bunko_seq'))
    on conflict (k) do update
      set v = excluded.v, mt = excluded.mt, sil = excluded.sil, seq = excluded.seq
      where excluded.mt > t.mt;
    if found then n := n + 1; end if;
  end loop;
  return n;
end $$;

revoke all on function public.bunko_izin(text) from public, anon, authenticated;
revoke all on function public.bunko_al(text, bigint, text, int), public.bunko_ver(text, jsonb) from public;
grant execute on function public.bunko_al(text, bigint, text, int), public.bunko_ver(text, jsonb) to anon, authenticated;

notify pgrst, 'reload schema';

-- Kodu üretir, veritabanında yalnızca özetini saklar ve ekranda bir kez gösterir
with r as materialized (
  select uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()) as b
), y as materialized (
  select string_agg(substr('23456789ABCDEFGHJKLMNPQRSTUVWXYZ', get_byte(r.b, s.i) % 32 + 1, 1), '' order by s.n) as kod
  from r, unnest(array[0,1,2,3,4,5,9,10,11,12,13,14,15,16,17,18]) with ordinality as s(i, n)
), z as (
  insert into public.bunko_alan (id, ozet) select 1, sha256(convert_to(y.kod, 'UTF8')) from y
  on conflict (id) do update set ozet = excluded.ozet
  returning id
)
select substr(kod,1,4)||'-'||substr(kod,5,4)||'-'||substr(kod,9,4)||'-'||substr(kod,13,4) as esitleme_kodu from y, z;
