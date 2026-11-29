import evidence from '../../data/verification.json';

export function GET() {
  return new Response(JSON.stringify(evidence, null, 2) + '\n', {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}
