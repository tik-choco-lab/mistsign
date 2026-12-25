# Grant and state record vectors

Copied unchanged from [protocol](https://github.com/tik-choco-lab/protocol)
`docs/data-contracts/test-vectors/` at commit `2544bfa`. The formats are specified there in
`docs/plans/auth/grant.md` and `state.md`. Every key is a public dummy; none is a credential.

`src/auth-vectors.test.ts` runs them. To update, copy the files again and change the commit above.

Cases for signed files are in `file-sign.json`, written by `node scripts/gen-file-sign-vectors.mjs`. The Go
`mistsign` CLI is expected to pass the same file. Cases for agreements are in `test/agreement`.
