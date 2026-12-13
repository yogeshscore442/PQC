import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { minify } from 'terser';
import JavaScriptObfuscator from 'javascript-obfuscator';

const ROOT = process.cwd();
const SRC_DIR = path.join(ROOT, 'app', 'static', 'js');
const DIST_DIR = path.join(ROOT, 'app', 'static', 'dist');

const TARGET_FILES = [
    'repositories.js',
    'e2ee_client.js',
    'ui_components.js',
    'app.js',
    'quantum_flow.js',
    'anti_tamper.js',
];

fs.mkdirSync(DIST_DIR, { recursive: true });

// Remove any stale source maps or artifacts before building
for (const entry of fs.readdirSync(DIST_DIR)) {
    if (entry.endsWith('.map') || entry.endsWith('.min.js') || entry === 'sri-manifest.json') {
        fs.unlinkSync(path.join(DIST_DIR, entry));
    }
}

const sriManifest = {};

for (const filename of TARGET_FILES) {
    const srcPath = path.join(SRC_DIR, filename);
    if (!fs.existsSync(srcPath)) {
        throw new Error(`Missing source file: ${srcPath}`);
    }
    const rawCode = fs.readFileSync(srcPath, 'utf8');

    // Step 1: Terser minification — strip ALL console.* debug/log statements, comments, and generate ZERO source maps
    const minified = await minify(rawCode, {
        compress: {
            drop_console: true,
            drop_debugger: true,
            dead_code: true,
            passes: 2,
        },
        mangle: {
            toplevel: false,
            reserved: [
                'QuantRepositories',
                'QuantE2EE',
                'QuantUI',
                'QuantCryptoFallback',
                'QuantumFlow',
                'handleLoginSubmit',
                'handleRegisterSubmit',
                'navigateTo',
                'startChatWith',
                'logoutUser',
            ],
        },
        format: {
            comments: false,
        },
        sourceMap: false,
    });

    if (!minified.code) {
        throw new Error(`Terser produced empty output for ${filename}`);
    }

    // Step 2: JavaScript Obfuscator — control-flow flattening, string-array base64 encoding, dead-code injection, identifier mangling
    const obfResult = JavaScriptObfuscator.obfuscate(minified.code, {
        compact: true,
        controlFlowFlattening: true,
        controlFlowFlatteningThreshold: 0.45,
        deadCodeInjection: true,
        deadCodeInjectionThreshold: 0.25,
        identifierNamesGenerator: 'hexadecimal',
        renameGlobals: false,
        selfDefending: false,
        stringArray: true,
        stringArrayEncoding: ['base64'],
        stringArrayRotate: true,
        stringArrayShuffle: true,
        stringArrayThreshold: 0.75,
        disableConsoleOutput: true,
        sourceMap: false,
    });

    const outCode = obfResult.getObfuscatedCode();
    const outName = filename.replace(/\.js$/, '.min.js');
    const outPath = path.join(DIST_DIR, outName);
    fs.writeFileSync(outPath, outCode, 'utf8');

    const sha384 = crypto.createHash('sha384').update(outCode, 'utf8').digest('base64');
    sriManifest[outName] = `sha384-${sha384}`;
    console.log(`[BUILD] ${filename} -> dist/${outName} (${Buffer.byteLength(outCode)} bytes, SRI: ${sriManifest[outName].slice(0, 20)}...)`);
}

fs.writeFileSync(path.join(DIST_DIR, 'sri-manifest.json'), JSON.stringify(sriManifest, null, 2), 'utf8');
console.log('[BUILD] Production obfuscated assets and SRI manifest ready.');
