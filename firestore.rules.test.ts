/**
 * ELANZA Firestore Security Rules Test Specification (Dirty Dozen)
 * Run against Firebase Emulator Suite with @firebase/rules-unit-testing.
 */

export interface SecurityTestCase {
  id: string;
  name: string;
  actor: { uid: string; email?: string; email_verified?: boolean } | null;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const dirtyDozenCases: SecurityTestCase[] = [
  {
    id: 'DD-01',
    name: 'Self-admin privilege escalation on user create',
    actor: { uid: 'attacker', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/attacker',
    payload: { uid: 'attacker', role: 'admin', balance: 99999, isBlocked: false, isVerified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-02',
    name: 'Unverified admin email spoofing',
    actor: { uid: 'spoof', email: 'oruc71049@gmail.com', email_verified: false },
    operation: 'list',
    path: 'adminLogs',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-03',
    name: 'Cross-user PII read on /users/{other}',
    actor: { uid: 'userB', email: 'b@example.com', email_verified: true },
    operation: 'get',
    path: 'users/userA',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-04',
    name: 'Bulk list scraping of ad contact phone subcollection',
    actor: null,
    operation: 'list',
    path: 'ads/ad1/contact',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-05',
    name: 'Shadow ghost field injection on ad create',
    actor: { uid: 'userA', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'ads/ad_ghost',
    payload: { ownerId: 'userA', ghostField: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-06',
    name: 'Owner self-promotion to VIP',
    actor: { uid: 'userA', email: 'a@example.com', email_verified: true },
    operation: 'update',
    path: 'ads/ad1',
    payload: { isVip: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-07',
    name: 'Identity spoofing ownerId on ad create',
    actor: { uid: 'userA', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'ads/ad_spoof',
    payload: { ownerId: 'userB', title: 'Spoofed' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-08',
    name: 'Self-review creation blocked',
    actor: { uid: 'userA', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'reviews/userA_userA',
    payload: { reviewerId: 'userA', targetUserId: 'userA', rating: 5, comment: 'Great' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-09',
    name: 'Unbacked favoritesCount increment without favorite doc',
    actor: { uid: 'userB', email: 'b@example.com', email_verified: true },
    operation: 'update',
    path: 'ads/ad1',
    payload: { favoritesCount: 2 },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-10',
    name: 'Non-participant reading conversation message',
    actor: { uid: 'userC', email: 'c@example.com', email_verified: true },
    operation: 'get',
    path: 'conversations/c1/messages/m1',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-11',
    name: 'Oversized document ID poisoning',
    actor: { uid: 'userA', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: `ads/${'a'.repeat(160)}`,
    payload: { ownerId: 'userA' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'DD-12',
    name: 'Admin deleting immutable audit log',
    actor: { uid: 'admin1', email: 'oruc71049@gmail.com', email_verified: true },
    operation: 'delete',
    path: 'adminLogs/log1',
    expected: 'PERMISSION_DENIED',
  },
];
