// What the open page of the administration is called, for the breadcrumb: a
// person, a gateway, a form. The pages of the menu have the name of their
// entry and say nothing.
export interface Place {
  /** `null` until it is read. */
  name: string | null;
  /** The page of the same entry it was opened from, when it is not its list. */
  under?: { page: string; name: string | null } | undefined;
}

class Trail {
  here = $state.raw<Place | null>(null);
}
export const trail = new Trail();
