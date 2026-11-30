import { getRule, validateSkill } from '@skillland/validator';

export function skilllandReport(input, folderName) {
  let skillMd = input;
  let files;
  if (Array.isArray(input)) {
    skillMd = input.find(file => file.path === 'SKILL.md')?.content;
    if (skillMd === undefined) return null;
    // Skillland uses the `in` operator to resolve local links.
    files = Object.create(null);
    for (const { path, content } of input) {
      if (path !== 'SKILL.md') files[path] = content;
    }
  }

  const { score, grade, areas, skipped, blocked, findings } = validateSkill({ skillMd, folderName, files });
  return {
    score, grade, areas, skipped, blocked,
    // The validator can include raw source, URLs and YAML parser input in messages.
    findings: findings.map(({ ruleId, severity, line, fix }) => ({
      ruleId, severity, line, fix, message: getRule(ruleId).problem,
    })),
  };
}
