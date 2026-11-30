export default function ScoreCircle({ score = 0, size = 64 }) {
  const color = score > 80 ? "var(--ok)" : score >= 60 ? "var(--warn)" : "var(--bad)";
  return (
    <div
      className="rounded-full border-4 flex items-center justify-center font-bold"
      style={{ width: size, height: size, borderColor: color, color }}
    >
      {score}
    </div>
  );
}
