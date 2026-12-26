import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'

import { DataTable, type DataTableColumn } from '@/components/DataTable'

interface RowItem {
  id: string
  name: string
  score: number
}

const ROWS: RowItem[] = [
  { id: '1', name: 'CORS Check', score: 5 },
  { id: '2', name: 'BOLA Leak', score: 9 },
  { id: '3', name: 'Headers Audit', score: 3 },
  { id: '4', name: 'JWT Alg None', score: 10 },
]

const COLUMNS: DataTableColumn<RowItem>[] = [
  { id: 'name', header: 'Name', accessor: (r) => r.name, sortable: true },
  { id: 'score', header: 'Score', accessor: (r) => r.score, sortable: true },
]

function getBodyNames(): string[] {
  const table = screen.getByRole('table')
  const rows = within(table).getAllByRole('row').slice(1)
  return rows.map((row) => within(row).getAllByRole('cell')[0].textContent ?? '')
}

describe('DataTable', () => {
  it('filters rows by search query across columns', async () => {
    const user = userEvent.setup()
    render(<DataTable data={ROWS} columns={COLUMNS} getRowKey={(r) => r.id} />)

    const input = screen.getByRole('searchbox')
    await user.type(input, 'bola')

    expect(getBodyNames()).toEqual(['BOLA Leak'])
    expect(screen.getByText('1 row')).toBeInTheDocument()
  })

  it('sorts ascending and descending when clicking a sortable column header', async () => {
    const user = userEvent.setup()
    render(<DataTable data={ROWS} columns={COLUMNS} getRowKey={(r) => r.id} />)

    const scoreBtn = screen.getByRole('button', { name: /score/i })
    await user.click(scoreBtn)
    expect(getBodyNames()).toEqual(['Headers Audit', 'CORS Check', 'BOLA Leak', 'JWT Alg None'])

    await user.click(scoreBtn)
    expect(getBodyNames()).toEqual(['JWT Alg None', 'BOLA Leak', 'CORS Check', 'Headers Audit'])
  })

  it('paginates rows and shows empty state when no rows match', async () => {
    const user = userEvent.setup()
    render(<DataTable data={ROWS} columns={COLUMNS} getRowKey={(r) => r.id} pageSize={2} />)

    expect(getBodyNames()).toEqual(['CORS Check', 'BOLA Leak'])
    expect(screen.getByText('Page 1 of 2')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /next page/i }))
    expect(getBodyNames()).toEqual(['Headers Audit', 'JWT Alg None'])

    await user.type(screen.getByRole('searchbox'), 'does-not-exist')
    expect(screen.getByText('No matching rows')).toBeInTheDocument()
  })
})
