import { api } from './client';
import type { FileEntry } from '$lib/types';

export const filesApi = {
	list: (path?: string) => {
		const qs = path ? `?path=${encodeURIComponent(path)}` : '';
		return api.get<FileEntry[]>(`/files/list${qs}`);
	},
	create: (data: { path: string; is_dir: boolean; content?: string }) =>
		api.post<{ created: boolean }>('/files/create', data),
	rename: (old_path: string, new_path: string) =>
		api.post<{ renamed: boolean }>('/files/rename', { old_path, new_path }),
	delete: (paths: string[]) => api.post<{ deleted: number }>('/files/delete', { paths }),
	upload: async (path: string, files: FileList | File[]) => {
		const formData = new FormData();
		formData.append('path', path);
		for (const file of files) {
			formData.append('file', file);
		}
		return api.postFormData<{ uploaded: number }>('/files/upload', formData);
	},
	download: async (path: string) => {
		const response = await api.fetchAuthenticated(
			'GET',
			`/files/download?path=${encodeURIComponent(path)}`
		);
		if (!response.ok) {
			throw new Error('Download failed');
		}
		const blob = await response.blob();
		const blobUrl = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = blobUrl;
		a.download = path.split('/').pop() || 'download';
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(blobUrl);
	},
	archive: (paths: string[], destination: string, format = 'zip') =>
		api.post<{ created: boolean }>('/files/archive', { paths, destination, format }),
	extract: (path: string, destination: string) =>
		api.post<{ extracted: boolean }>('/files/extract', { path, destination }),
	chmod: (path: string, mode: string) =>
		api.put<{ changed: boolean }>('/files/chmod', { path, mode }),
	readContent: (path: string) => {
		const qs = `?path=${encodeURIComponent(path)}`;
		return api.get<{ content: string }>(`/files/content${qs}`);
	},
	writeContent: (path: string, content: string) =>
		api.put<{ saved: boolean }>('/files/content', { path, content })
};
