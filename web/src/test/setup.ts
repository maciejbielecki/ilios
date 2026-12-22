import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach } from 'vitest';

// A busy machine renders slowly; the default of 1 s would fail tests that are right.
configure({ asyncUtilTimeout: 5000 });

// Vitest runs without globals, so Testing Library's auto-cleanup must be registered explicitly.
afterEach(() => cleanup());

