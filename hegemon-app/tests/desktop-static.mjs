// Standalone check for reduced offline worktrees without the app's full dev dependencies.
import { createRequire } from 'node:module';
import { readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
const ts = createRequire(import.meta.url)(process.argv[2] ? resolve(process.argv[2]) : 'typescript');
const options = {target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler, strict: true, noEmit: true,
  types: [], jsx: ts.JsxEmit.ReactJSX };
const files = ['src', 'electron'].flatMap(dir =>
  readdirSync(dir, {recursive:true}).filter(f=>/\.tsx?$/.test(f)).map(f=>join(dir,f)));
console.log('TypeScript',ts.version);
const ui = ts.createProgram(files,options);
const coreFiles = ['src/appGuards.ts','src/lib/address.ts','src/lib/addressGuards.ts',
  'src/lib/config.ts','src/lib/format.ts','src/lib/connections.ts'];
const core = ts.createProgram(coreFiles,options);
const errors = [...ui.getSyntacticDiagnostics(), ...ts.getPreEmitDiagnostics(core)];
if (errors.length) {
  console.error(ts.formatDiagnostics(errors,{getCanonicalFileName:x=>x,getCurrentDirectory:process.cwd,getNewLine:()=>'\n'}));
  process.exit(1);
}
console.log('Syntax OK for', files.length, 'TS/TSX files');
console.log('Strict typecheck OK for', coreFiles.join(', '),'and their local dependencies');
