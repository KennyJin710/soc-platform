import { ref, reactive } from 'vue'

export function usePagination(fetchFn, defaultPageSize = 20) {
  const loading = ref(false)
  const data = ref([])
  const total = ref(0)
  const pagination = reactive({
    page: 1,
    pageSize: defaultPageSize,
  })

  async function loadData(params = {}) {
    loading.value = true
    try {
      const res = await fetchFn({
        page: pagination.page,
        page_size: pagination.pageSize,
        ...params,
      })
      data.value = res.items || res.data || res.list || []
      total.value = res.total || data.value.length
    } finally {
      loading.value = false
    }
  }

  function handleCurrentChange(page) {
    pagination.page = page
  }

  function handleSizeChange(size) {
    pagination.pageSize = size
    pagination.page = 1
  }

  return { loading, data, total, pagination, loadData, handleCurrentChange, handleSizeChange }
}
