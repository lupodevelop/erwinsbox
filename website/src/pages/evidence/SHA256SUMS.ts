import evidence from '../../data/verification.json';

export function GET() {
  const checksums = evidence.artifacts.map(({ sha256, file }) => `${sha256}  ${file}`).join('\n');
  return new Response(checksums + '\n', {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}
