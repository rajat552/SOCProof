export const COPY = {
  app: {
    name: 'SOCProof',
    tagline: 'Evidence-first AI verification',
    headerTitle: 'Security Investigation Verifier',
    headerSubtitle:
      'Check whether AI-generated security reports match real log evidence and MITRE ATT&CK.',
  },
  nav: {
    workspace: 'Workspace',
    stressTest: 'Stress-Testing & Benchmarks',
    governance: 'Reference & Settings',
    overview: 'Overview',
    newAnalysis: 'New Analysis',
    analyses: 'Analyses',
    adversary: 'Adversary Lab',
    benchmarks: 'Benchmarks',
    datasets: 'Datasets',
    references: 'ATT&CK Reference',
    settings: 'Settings',
  },
  workflow: [
    {
      stage: 1 as const,
      title: '1. Upload Alert',
      sub: 'Clean and prepare log data',
    },
    {
      stage: 2 as const,
      title: '2. Stress-Test',
      sub: 'Test with tricky or altered inputs',
    },
    {
      stage: 3 as const,
      title: '3. Verify Claims',
      sub: 'Check every claim against evidence',
    },
    {
      stage: 4 as const,
      title: '4. Fix & Re-Check',
      sub: 'Repair issues and confirm verdict',
    },
  ],
  metrics: {
    catchRate:
      'Error Catch-Rate (Recall): How many real or planted AI errors SOCProof successfully caught.',
    precision:
      'Precision: How often a flagged issue was a real error rather than a false alarm.',
    f1: 'F1-Score: Balanced score combining Precision and Error Catch-Rate.',
    fpr: 'False-Positive Rate: How often valid AI output was flagged by mistake (lower is better).',
    groundedClaims:
      'Grounded Claim Rate: Percentage of AI statements backed by real log evidence.',
    breakRate:
      'Break-Rate: How often adversarial tests caused the AI to make a mistake (lower is better).',
  },
  states: {
    loadingAnalysis: 'Your security alert is being analysed. This may take a moment.',
    noAnalyses: 'No analyses yet. Upload or paste a security alert to run your first check.',
    noRuns: 'No model runs yet. Choose a model above and click Run Model & Verify.',
    noFindings: 'No issues were flagged. All checked claims matched the available evidence.',
    serverError:
      'We could not complete your request because the server returned an error. Please try again.',
  },
} as const
