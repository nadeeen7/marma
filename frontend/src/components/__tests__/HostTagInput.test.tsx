import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'

import { HostTagInput } from '@/components/HostTagInput'

function Harness() {
  const [hosts, setHosts] = useState<string[]>([])
  return <HostTagInput value={hosts} onChange={setHosts} id="hosts" />
}

describe('HostTagInput', () => {
  it('adds normalized unique host tags and removes them', async () => {
    const user = userEvent.setup()
    render(<Harness />)

    const input = screen.getByRole('textbox')
    await user.type(input, 'https://API.Example.com/v1{enter}')
    expect(screen.getByText('api.example.com')).toBeInTheDocument()

    // Duplicate should be ignored
    await user.type(input, 'api.example.com{enter}')
    expect(screen.getAllByText('api.example.com')).toHaveLength(1)

    await user.type(input, 'localhost:8080')
    await user.click(screen.getByRole('button', { name: /add host/i }))
    expect(screen.getByText('localhost:8080')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /remove host api\.example\.com/i }))
    expect(screen.queryByText('api.example.com')).not.toBeInTheDocument()
  })
})
