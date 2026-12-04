-- Describe every object of the cedar_pg extension, one sorted line each. tests/upgrade.sh runs it
-- in an upgraded database and in a freshly created one and requires identical output: an upgrade
-- must leave the same functions, signatures, bodies, flags, privileges, tables, indexes,
-- constraints, triggers and comments as CREATE EXTENSION at the new version.
\set QUIET on
\pset format unaligned
\pset tuples_only on
with ext as (select oid from pg_extension where extname = 'cedar_pg'),
members as (
  select d.classid, d.objid from pg_depend d, ext
   where d.refclassid = 'pg_extension'::regclass and d.refobjid = ext.oid and d.deptype = 'e'
),
rels as (
  select c.oid, c.relname, c.relkind, c.relacl from pg_class c
   where c.oid in (select objid from members where classid = 'pg_class'::regclass)
)
select line from (
  select 'extension ' || extname || ' schema=' || extnamespace::regnamespace || ' relocatable=' || extrelocatable as line
    from pg_extension where extname = 'cedar_pg'
  union all
  select format('function %s returns %s lang=%s volatile=%s strict=%s parallel=%s secdef=%s leakproof=%s cost=%s rows=%s config=%s acl=%s probin=%s src=%s comment=%s',
                p.oid::regprocedure, pg_get_function_result(p.oid), l.lanname, p.provolatile, p.proisstrict,
                p.proparallel, p.prosecdef, p.proleakproof, p.procost, p.prorows, p.proconfig, p.proacl,
                p.probin, md5(p.prosrc), obj_description(p.oid, 'pg_proc'))
    from pg_proc p join pg_language l on l.oid = p.prolang
   where p.oid in (select objid from members where classid = 'pg_proc'::regclass)
  union all
  select format('function-args %s: %s', p.oid::regprocedure, pg_get_function_arguments(p.oid))
    from pg_proc p where p.oid in (select objid from members where classid = 'pg_proc'::regclass)
  union all
  select format('type %s typtype=%s len=%s align=%s storage=%s in=%s out=%s acl=%s',
                t.oid::regtype, t.typtype, t.typlen, t.typalign, t.typstorage, t.typinput, t.typoutput, t.typacl)
    from pg_type t where t.oid in (select objid from members where classid = 'pg_type'::regclass)
  union all
  select format('relation %s kind=%s acl=%s comment=%s', r.oid::regclass, r.relkind, r.relacl, obj_description(r.oid, 'pg_class'))
    from rels r
  union all
  select format('column %s.%s %s notnull=%s default=%s', r.oid::regclass, a.attname,
                format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(ad.adbin, ad.adrelid))
    from rels r join pg_attribute a on a.attrelid = r.oid and a.attnum > 0 and not a.attisdropped
    left join pg_attrdef ad on ad.adrelid = r.oid and ad.adnum = a.attnum
  union all
  select format('index %s on %s: %s', i.indexrelid::regclass, i.indrelid::regclass, pg_get_indexdef(i.indexrelid))
    from pg_index i where i.indrelid in (select oid from rels)
  union all
  select format('constraint %s on %s: %s', c.conname, c.conrelid::regclass, pg_get_constraintdef(c.oid))
    from pg_constraint c where c.conrelid in (select oid from rels)
  union all
  select format('trigger %s', pg_get_triggerdef(t.oid))
    from pg_trigger t where t.tgrelid in (select oid from rels) and not t.tgisinternal
  union all
  select format('policy %s on %s', pol.polname, pol.polrelid::regclass)
    from pg_policy pol where pol.polrelid in (select oid from rels)
  union all
  select format('cast %s -> %s', c.castsource::regtype, c.casttarget::regtype)
    from pg_cast c where c.oid in (select objid from members where classid = 'pg_cast'::regclass)
  union all
  select format('operator %s', o.oid::regoperator)
    from pg_operator o where o.oid in (select objid from members where classid = 'pg_operator'::regclass)
  union all
  select format('member-count %s %s', classid::regclass, count(*)) from members group by classid
) x
order by line collate "C";
