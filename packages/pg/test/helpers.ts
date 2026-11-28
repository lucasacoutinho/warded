import {
  formatObjectRef,
  formatUserRef,
  normalizeTuple,
  Warded,
  type Tuple,
} from "warded";

export { formatObjectRef, formatUserRef, Warded };

export const parseTupleInputForTest = (user: string, relation: string, object: string): Tuple => {
  const tuple = normalizeTuple({ user, relation, object });
  if (!tuple) throw new Error(`Invalid tuple (${user}, ${relation}, ${object})`);
  return tuple;
};
