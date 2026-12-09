/**
 * Ops (3-ops.md): decoding, encoding, the field tables, extension names.
 *
 * Browser-safe: no Node APIs.
 */

export * from './op.ts';
export * from './fields.ts';
export { ShapeError, NotInV1, type Codec } from './codec.ts';
export { UnknownZone } from './shapes.ts';
export { extensionNameValid } from '../model/validate.ts';
