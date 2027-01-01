// Aufräumen ungenutzter Docker-Images: die zwei Varianten, für den Knopf am Server und die Gruppen-Regel.

import type { ChoiceOption } from '../components/lcm-choice';
import { t } from './i18n';

export type PruneVariant = 'dangling' | 'all';

/** Gespeicherte Regeln ohne Angabe löschen alle ungenutzten Images. */
export function pruneVariantOf(command: string): PruneVariant {
  return command.trim() === 'dangling' ? 'dangling' : 'all';
}

export function pruneLabel(variant: PruneVariant): string {
  return variant === 'dangling' ? t('serverOps.docker.prune.variant.dangling.label') : t('serverOps.docker.prune.variant.all.label');
}

export function pruneChoices(): ChoiceOption[] {
  return [
    { id: 'dangling', label: pruneLabel('dangling'), description: t('serverOps.docker.prune.variant.dangling.text') },
    { id: 'all', label: pruneLabel('all'), description: t('serverOps.docker.prune.variant.all.text') },
  ];
}
