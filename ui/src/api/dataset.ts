/**
 * The dataset this page read its data from (`GET identity`'s `dataset`, decision record 0240):
 * the first one it saw. Every change carries it (`X-Picket-Dataset`, api/http.ts), so once an
 * instance recovery replaced the data, core refuses what this page sends (`409 dataset_replaced`)
 * until it is reloaded: a draft made from what the recovery replaced never overwrites what it
 * brought back.
 */
let pageDataset: string | null = null;

/** The page's dataset, once known. */
export function currentPageDataset(): string | null {
  return pageDataset;
}

/** Sets the page's dataset the first time it is known (app-shell.tsx); later ones change nothing. */
export function notePageDataset(dataset: string | undefined): string | null {
  if (pageDataset === null && dataset) pageDataset = dataset;
  return pageDataset;
}

/** For tests: a page that hasn't read its dataset yet. */
export function resetPageDataset() {
  pageDataset = null;
}
