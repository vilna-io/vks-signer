-- name: RPCSourceList :many
SELECT chain_gid, source_id FROM public.rpc_sources ORDER BY chain_gid;

-- name: RPCSourceGet :one
SELECT chain_gid, source_id, config_ciphertext FROM public.rpc_sources WHERE chain_gid = $1;

-- name: RPCSourceReplace :exec
INSERT INTO public.rpc_sources (chain_gid, source_id, config_ciphertext) VALUES ($1, $2, $3)
ON CONFLICT (chain_gid) DO UPDATE SET source_id = EXCLUDED.source_id, config_ciphertext = EXCLUDED.config_ciphertext;

-- name: RPCSourceDelete :exec
DELETE FROM public.rpc_sources WHERE chain_gid = $1;
